use crate::audit;
use crate::auth::Auth;
use crate::bus::{BusMessage, MessageBus};
use crate::config::FrameworkSection;
use crate::config_store::ConfigStore;
use crate::log_query::{EventsQuery, ServerQuery};
use crate::html::{
    ADMIN_DASHBOARD_HTML, APP_CORE_JS, APP_FILES_JS, APP_NOTES_JS, APP_OPS_JS,
    BYTEHIVE_ICON_32_PNG, BYTEHIVE_ICON_64_PNG, PORTAL_HTML, SETUP_HTML,
};
use crate::registry::AppRegistry;
use crate::safefs::{EntryKind, RelPath, SafeRoot};
use crate::settings::{SettingsError, SettingsStore, UserSettingsPatch};
use crate::shares::{ShareError, ShareStore};
use crate::users::{AuthContext, AuthMethod, Group, UserEntry, UserStore};

use axum::{
    body::Body,
    extract::{OriginalUri, Path, Request, State},
    http::{HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse, Response,
    },
    routing::{delete, get, post, put},
    Extension, Json, Router,
};
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::Arc;
use tokio_stream::wrappers::UnboundedReceiverStream;
use tower_http::cors::{Any, CorsLayer};

const BYTEHIVE_ICON_SVG: &str = include_str!("../assets/bytehive-icon.svg");
const BYTEHIVE_LOGO_FULL_SVG: &str = include_str!("../assets/bytehive-logo-full.svg");

#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub path: String,
    pub query: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
    pub auth: Option<AuthContext>,
}

impl HttpRequest {
    pub fn json(&self) -> Result<serde_json::Value, serde_json::Error> {
        serde_json::from_slice(&self.body)
    }
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub content_type: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn ok_json(value: impl serde::Serialize) -> Self {
        let body = serde_json::to_vec_pretty(&value).unwrap_or_default();
        Self {
            status: 200,
            content_type: "application/json; charset=utf-8".into(),
            headers: HashMap::new(),
            body,
        }
    }
    pub fn ok_html(html: impl Into<Vec<u8>>) -> Self {
        Self {
            status: 200,
            content_type: "text/html; charset=utf-8".into(),
            headers: HashMap::new(),
            body: html.into(),
        }
    }
    pub fn ok_text(text: impl Into<String>) -> Self {
        Self {
            status: 200,
            content_type: "text/plain; charset=utf-8".into(),
            headers: HashMap::new(),
            body: text.into().into_bytes(),
        }
    }
    pub fn not_found(msg: impl Into<String>) -> Self {
        let body = json!({ "error": msg.into() });
        Self {
            status: 404,
            content_type: "application/json".into(),
            headers: HashMap::new(),
            body: serde_json::to_vec(&body).unwrap_or_default(),
        }
    }
    pub fn unauthorized() -> Self {
        Self {
            status: 401,
            content_type: "application/json".into(),
            headers: HashMap::new(),
            body: serde_json::to_vec(&json!({"error":"unauthorized"})).unwrap_or_default(),
        }
    }
    pub fn forbidden() -> Self {
        Self {
            status: 403,
            content_type: "application/json".into(),
            headers: HashMap::new(),
            body: serde_json::to_vec(&json!({"error":"forbidden — admin role required"}))
                .unwrap_or_default(),
        }
    }
    pub fn bad_request(msg: impl Into<String>) -> Self {
        let body = json!({ "error": msg.into() });
        Self {
            status: 400,
            content_type: "application/json".into(),
            headers: HashMap::new(),
            body: serde_json::to_vec(&body).unwrap_or_default(),
        }
    }
    pub fn conflict(msg: impl Into<String>) -> Self {
        let body = json!({ "error": msg.into() });
        Self {
            status: 409,
            content_type: "application/json".into(),
            headers: HashMap::new(),
            body: serde_json::to_vec(&body).unwrap_or_default(),
        }
    }
    pub fn internal_error(msg: impl Into<String>) -> Self {
        let body = json!({ "error": msg.into() });
        Self {
            status: 500,
            content_type: "application/json".into(),
            headers: HashMap::new(),
            body: serde_json::to_vec(&body).unwrap_or_default(),
        }
    }
    pub fn with_header(mut self, key: impl Into<String>, val: impl Into<String>) -> Self {
        self.headers.insert(key.into(), val.into());
        self
    }
}

#[derive(Clone)]
pub struct ApiState {
    pub registry: Arc<AppRegistry>,
    pub bus: Arc<MessageBus>,
    pub auth: Arc<Auth>,
    pub users: Arc<UserStore>,
    pub shares: Arc<ShareStore>,
    pub settings: SettingsStore,
    pub web_root: String,
}

pub struct ApiServer {
    addr: String,
    registry: Arc<AppRegistry>,
    bus: Arc<MessageBus>,
    auth: Arc<Auth>,
    users: Arc<UserStore>,
    shares: Arc<ShareStore>,
    settings: SettingsStore,
    web_root: String,
}

/// Control handle for a server started with graceful shutdown enabled.
///
/// Dropping the handle signals axum to stop accepting connections, finish
/// in-flight requests, and waits for the server thread to exit. This avoids
/// leaking the server's runtime worker threads in test harnesses.
pub struct ApiServerHandle {
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
    join: Option<std::thread::JoinHandle<()>>,
}

impl ApiServerHandle {
    /// Signal graceful shutdown and block until the server thread joins.
    pub fn shutdown(mut self) {
        self.shutdown_internal();
    }

    fn shutdown_internal(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

impl Drop for ApiServerHandle {
    fn drop(&mut self) {
        self.shutdown_internal();
    }
}

impl ApiServer {
    pub fn new(
        addr: impl Into<String>,
        registry: Arc<AppRegistry>,
        bus: Arc<MessageBus>,
        auth: Arc<Auth>,
        users: Arc<UserStore>,
        shares: Arc<ShareStore>,
        web_root: impl Into<String>,
    ) -> Self {
        // The registry carries the framework config path; per-user settings
        // live in `<config_dir>/users/<username>.toml`.
        let settings = SettingsStore::from_config_path(registry.config_path());
        Self {
            addr: addr.into(),
            registry,
            bus,
            auth,
            users,
            shares,
            settings,
            web_root: web_root.into(),
        }
    }

    pub fn start(self) -> Result<std::thread::JoinHandle<()>, std::io::Error> {
        self.start_internal(None, false).map(|(join, _)| join)
    }

    /// Start the API server on an already-bound listener.
    ///
    /// This avoids the drop/rebind race of `start()`: callers (tests) can bind
    /// `127.0.0.1:0`, read the actual address, and hand the listener over
    /// without releasing the port. The listener is switched to non-blocking
    /// mode here and adopted by the spawned runtime.
    pub fn start_with_listener(
        self,
        listener: std::net::TcpListener,
    ) -> Result<std::thread::JoinHandle<()>, std::io::Error> {
        listener.set_nonblocking(true)?;
        self.start_internal(Some(listener), false).map(|(join, _)| join)
    }

    /// Start the API server with graceful shutdown control.
    ///
    /// Returns an [`ApiServerHandle`] whose `shutdown()` (or drop) signals the
    /// axum server to stop and joins the runtime thread, releasing its worker
    /// threads. `start()`/`start_with_listener()` keep their original
    /// detached-thread behavior for production and callers that need it.
    pub fn start_with_shutdown(self) -> Result<ApiServerHandle, std::io::Error> {
        self.start_internal(None, true)
            .map(|(join, shutdown_tx)| ApiServerHandle {
                shutdown_tx,
                join: Some(join),
            })
    }

    /// Start the API server on an already-bound listener with graceful
    /// shutdown control (see [`ApiServer::start_with_shutdown`]).
    pub fn start_with_listener_shutdown(
        self,
        listener: std::net::TcpListener,
    ) -> Result<ApiServerHandle, std::io::Error> {
        listener.set_nonblocking(true)?;
        self.start_internal(Some(listener), true)
            .map(|(join, shutdown_tx)| ApiServerHandle {
                shutdown_tx,
                join: Some(join),
            })
    }

    fn start_internal(
        self,
        listener: Option<std::net::TcpListener>,
        graceful: bool,
    ) -> Result<
        (
            std::thread::JoinHandle<()>,
            Option<tokio::sync::oneshot::Sender<()>>,
        ),
        std::io::Error,
    > {
        let Self {
            addr,
            registry,
            bus,
            auth,
            users,
            shares,
            settings,
            web_root,
        } = self;
        let state = ApiState {
            registry,
            bus,
            auth,
            users,
            shares,
            settings,
            web_root,
        };
        let (shutdown_tx, shutdown_rx) = if graceful {
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            (Some(tx), Some(rx))
        } else {
            (None, None)
        };
        let join = std::thread::Builder::new()
            .name("http-api".into())
            .spawn(move || {
                // Route handlers (`route_http`) are synchronous and do blocking
                // filesystem/zip work. Keep them off the async workers via
                // `spawn_blocking` in `dispatch_to_registry` (below), and size
                // the pool generously so one big zip can't starve the portal.
                // Override with BYTEHIVE_HTTP_WORKERS if needed.
                let workers: usize = std::env::var("BYTEHIVE_HTTP_WORKERS")
                    .ok()
                    .and_then(|v| v.parse().ok())
                    .filter(|&n| n >= 2)
                    .unwrap_or(8);
                log::info!("http-api runtime worker_threads={workers}");
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(workers)
                    .enable_all()
                    .build()
                    .expect("tokio runtime");
                rt.block_on(async move {
                    let router = build_router(state);
                    let listener = match listener {
                        Some(listener) => tokio::net::TcpListener::from_std(listener)
                            .unwrap_or_else(|e| panic!("adopt listener {addr}: {e}")),
                        None => tokio::net::TcpListener::bind(&addr)
                            .await
                            .unwrap_or_else(|e| panic!("bind {addr}: {e}")),
                    };
                    log::info!("ByteHive portal -> http://{addr}/");
                    log::info!("ByteHive admin  -> http://{addr}/admin");
                    let server = axum::serve(listener, router);
                    match shutdown_rx {
                        Some(rx) => server
                            .with_graceful_shutdown(async move {
                                let _ = rx.await;
                            })
                            .await
                            .expect("axum serve"),
                        None => server.await.expect("axum serve"),
                    }
                });
            })?;
        Ok((join, shutdown_tx))
    }
}

fn build_router(state: ApiState) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(Any)
        .allow_methods(Any)
        .allow_headers(Any);

    let admin_ops = Router::new()
        .route("/users", get(list_users_handler))
        .route("/users", post(create_user_handler))
        .route("/users/:username", put(update_user_handler))
        .route("/users/:username", delete(delete_user_handler))
        .route("/groups", get(list_groups_handler))
        .route("/groups", post(create_group_handler))
        .route("/groups/:name", delete(delete_group_handler))
        .route("/groups/:name/members/:username", post(add_member_handler))
        .route(
            "/groups/:name/members/:username",
            delete(remove_member_handler),
        )
        .route("/apikeys", get(list_apikeys_handler))
        .route("/apikeys", post(create_apikey_handler))
        .route("/apikeys/:name", delete(revoke_apikey_handler))
        .route("/config/export", get(export_config_handler))
        .route("/status", get(core_status_handler))
        .route("/apps", get(list_apps_handler))
        .route("/onboarding", get(onboarding_get_handler))
        .route("/onboarding/complete", post(onboarding_complete_handler))
        .route("/spaces", get(get_spaces_handler).put(put_spaces_handler))
        .route(
            "/shares",
            get(list_shares_handler).post(create_share_handler),
        )
        .route("/shares/:id", delete(delete_share_handler))
        .route("/shares/:id/folders", get(list_share_folders_handler))
        .route("/apps/:name", get(app_info_handler))
        .route(
            "/apps/:name/config",
            put(update_config_handler).delete(delete_app_config_handler),
        )
        .route("/apps/:name/start", post(start_app_handler))
        .route("/apps/:name/stop", post(stop_app_handler))
        .route("/apps/:name/restart", post(restart_app_handler))
        .route("/framework/config", get(framework_config_get_handler).put(framework_config_put_handler))
        .route("/logs/events", get(logs_events_handler))
        .route("/logs/server", get(logs_server_handler))
        .route("/events", get(events_handler))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            admin_middleware,
        ));

    let authenticated_auth = Router::new()
        .route("/me", get(me_handler))
        .route("/me/apps", get(me_apps_handler))
        .route(
            "/me/settings",
            get(me_settings_get_handler).patch(me_settings_patch_handler),
        )
        .route("/logout", post(logout_handler))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ));

    let public_auth = Router::new()
        .route("/login", post(login_handler))
        .route("/setup", post(setup_api_handler));

    let api_proxy = Router::new()
        .route("/events", get(user_events_handler))
        .fallback(proxy_handler)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ));

    let apps_proxy = Router::new()
        .fallback(proxy_handler)
        .layer(middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ));

    let admin_page =
        Router::new()
            .route("/", get(admin_handler))
            .layer(middleware::from_fn_with_state(
                state.clone(),
                admin_middleware,
            ));

    Router::new()
        .route("/setup", get(setup_page_handler))
        .route("/", get(portal_handler))
        .route("/bytehive-icon.svg", get(bytehive_icon_handler))
        .route("/bytehive-logo-full.svg", get(bytehive_logo_full_handler))
        .route("/bytehive_icon_32x32.png", get(bytehive_icon_32_handler))
        .route("/bytehive_icon_64x64.png", get(bytehive_icon_64_handler))
        .route("/bytehive-app-core.js", get(app_core_js_handler))
        .route("/bytehive-app-ops.js", get(app_ops_js_handler))
        .route("/bytehive-app-files.js", get(app_files_js_handler))
        .route("/bytehive-app-notes.js", get(app_notes_js_handler))
        .route("/web/*path", get(static_handler))
        .route("/s/:token", get(share_handler).post(share_handler))
        .nest("/api/auth", public_auth.merge(authenticated_auth))
        .nest("/api/core", admin_ops)
        .nest("/admin", admin_page)
        .nest("/apps", apps_proxy)
        .nest("/api", api_proxy)
        .with_state(state)
        .layer(cors)
}

async fn auth_middleware(State(s): State<ApiState>, mut req: Request, next: Next) -> Response {
    if s.users.needs_setup() {
        return (
            StatusCode::FOUND,
            [(axum::http::header::LOCATION, "/setup")],
        )
            .into_response();
    }

    if let Some(ctx) = resolve_auth_context(&s, &req) {
        if let AuthMethod::Session = ctx.method {
            if let Some(tok) = extract_bearer_or_cookie(&req, &s) {
                s.users.refresh(&tok);
            }
        }
        inject_auth_context(&mut req, &ctx);
        req.extensions_mut().insert(ctx);
        return next.run(req).await;
    }

    let path = req.uri().path().to_string();
    if path.starts_with("/apps/") {
        (
            StatusCode::FOUND,
            [(
                axum::http::header::LOCATION,
                format!("/?redirect={}", urlencoded(&path)),
            )],
        )
            .into_response()
    } else {
        (
            StatusCode::UNAUTHORIZED,
            Json(json!({"error":"authentication required"})),
        )
            .into_response()
    }
}

async fn admin_middleware(State(s): State<ApiState>, mut req: Request, next: Next) -> Response {
    if s.users.needs_setup() {
        return (
            StatusCode::FOUND,
            [(axum::http::header::LOCATION, "/setup")],
        )
            .into_response();
    }

    if let Some(ctx) = resolve_auth_context(&s, &req) {
        if ctx.is_admin() {
            if let AuthMethod::Session = ctx.method {
                if let Some(tok) = extract_bearer_or_cookie(&req, &s) {
                    s.users.refresh(&tok);
                }
            }
            inject_auth_context(&mut req, &ctx);
            req.extensions_mut().insert(ctx);
            return next.run(req).await;
        }

        let path = req.uri().path().to_string();
        if path == "/admin" || path == "/admin/" {
            return (
                StatusCode::FOUND,
                [(axum::http::header::LOCATION, "/?redirect=/admin")],
            )
                .into_response();
        }
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error":"admin role required"})),
        )
            .into_response();
    }

    let path = req.uri().path().to_string();
    if path == "/admin" || path == "/admin/" {
        return (
            StatusCode::FOUND,
            [(
                axum::http::header::LOCATION,
                format!("/?redirect={}", urlencoded(&path)),
            )],
        )
            .into_response();
    }
    (
        StatusCode::UNAUTHORIZED,
        Json(json!({"error":"authentication required"})),
    )
        .into_response()
}

fn resolve_auth_context(s: &ApiState, req: &Request) -> Option<AuthContext> {
    let cookie_tok = req
        .headers()
        .get("cookie")
        .and_then(|v| v.to_str().ok())
        .and_then(|h| parse_cookie(h, "cc_session"))
        .map(|t| t.to_string());

    let bearer_tok = req
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer ").map(|t| t.trim().to_string()))
        .or_else(|| {
            req.uri()
                .query()
                .unwrap_or("")
                .split('&')
                .find_map(|p| p.strip_prefix("token=").map(|v| v.to_string()))
        });

    if let Some(tok) = &cookie_tok {
        if let Some(sess) = s.users.validate(tok) {
            let groups = s.users.groups_for_user(&sess.username);
            return Some(AuthContext {
                username: sess.username.clone(),
                display_name: sess.display_name.clone(),
                groups,
                method: AuthMethod::Session,
            });
        }
    }

    if let Some(tok) = &bearer_tok {
        return s.users.authenticate_credential(tok);
    }

    None
}

fn extract_bearer_or_cookie(req: &Request, s: &ApiState) -> Option<String> {
    let _ = s;
    req.headers()
        .get("cookie")
        .and_then(|v| v.to_str().ok())
        .and_then(|h| parse_cookie(h, "cc_session"))
        .map(|t| t.to_string())
        .or_else(|| {
            req.headers()
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.strip_prefix("Bearer ").map(|t| t.trim().to_string()))
        })
}

fn inject_auth_context(req: &mut Request, ctx: &AuthContext) {
    if let Ok(v) = ctx.username.parse::<axum::http::HeaderValue>() {
        req.headers_mut().insert("x-bytehive-user", v);
    }
    let role_str = if ctx.is_admin() {
        "admin"
    } else if ctx.can_write() {
        "user"
    } else {
        "readonly"
    };
    if let Ok(v) = role_str.parse::<axum::http::HeaderValue>() {
        req.headers_mut().insert("x-bytehive-role", v);
    }
}

#[derive(Deserialize)]
struct LoginBody {
    username: String,
    password: String,
}

async fn login_handler(State(s): State<ApiState>, Json(body): Json<LoginBody>) -> Response {
    let users = s.users.clone();
    let attempted_username = body.username.clone();
    let result = tokio::task::spawn_blocking(move || users.login(&body.username, &body.password))
        .await
        .unwrap_or_else(|e| {
            log::error!("login task panicked: {e}");
            None
        });

    match result {
        Some(sess) => {
            let groups = s.users.groups_for_user(&sess.username);
            audit::info(
                &s.bus,
                "auth.login",
                &sess.username,
                json!({
                    "username": &sess.username,
                    "method": "password",
                }),
            );
            let cookie = format!(
                "cc_session={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}",
                sess.token,
                sess.ttl_secs()
            );
            (
                StatusCode::OK,
                [(axum::http::header::SET_COOKIE, cookie)],
                Json(json!({
                    "ok": true,
                    "user": {
                        "username":     sess.username,
                        "display_name": sess.display_name,
                        "groups":       groups,
                    }
                })),
            )
                .into_response()
        }
        None => {
            audit::warn(
                &s.bus,
                "auth.login_failed",
                &attempted_username,
                json!({
                    "username": &attempted_username,
                    "reason": "invalid_credentials",
                }),
            );
            (
                StatusCode::UNAUTHORIZED,
                Json(json!({"ok":false,"error":"invalid username or password"})),
            )
                .into_response()
        }
    }
}

async fn logout_handler(
    State(s): State<ApiState>,
    Extension(ctx): Extension<AuthContext>,
    headers: HeaderMap,
) -> impl IntoResponse {
    if let Some(tok) = headers
        .get("cookie")
        .and_then(|v| v.to_str().ok())
        .and_then(|h| parse_cookie(h, "cc_session"))
    {
        s.users.logout(tok);
    }
    audit::info(
        &s.bus,
        "auth.logout",
        &ctx.username,
        json!({ "username": &ctx.username }),
    );
    (
        StatusCode::OK,
        [(
            axum::http::header::SET_COOKIE,
            "cc_session=; Path=/; HttpOnly; Max-Age=0",
        )],
        Json(json!({"ok":true})),
    )
}

async fn me_handler(State(s): State<ApiState>, headers: HeaderMap) -> Response {
    if s.users.needs_setup() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"ok":false,"error":"setup required"})),
        )
            .into_response();
    }
    let cookie_tok = headers
        .get("cookie")
        .and_then(|v| v.to_str().ok())
        .and_then(|h| parse_cookie(h, "cc_session"))
        .map(|t| t.to_string());
    let bearer_tok = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer ").map(|t| t.trim().to_string()));

    let session = cookie_tok
        .as_deref()
        .and_then(|t| s.users.validate(t))
        .or_else(|| bearer_tok.as_deref().and_then(|t| s.users.validate(t)));

    match session {
        Some(sess) => {
            let groups = s.users.groups_for_user(&sess.username);
            Json(json!({
                "ok": true,
                "user": {
                    "username":     sess.username,
                    "display_name": sess.display_name,
                    "groups":       groups,
                }
            }))
            .into_response()
        }
        None => (StatusCode::UNAUTHORIZED, Json(json!({"ok":false}))).into_response(),
    }
}

/// Browser-usable web apps for the authenticated user. Returns only apps that
/// are shown in the navigation and have a UI prefix; no config/auth fields.
async fn me_apps_handler(State(s): State<ApiState>) -> impl IntoResponse {
    let apps: Vec<serde_json::Value> = s
        .registry
        .all_app_infos()
        .into_iter()
        .filter(|a| a.show_in_nav && a.ui_prefix.is_some())
        .map(|a| {
            json!({
                "name": a.name,
                "version": a.version,
                "description": a.description,
                "nav_label": a.nav_label,
                "nav_icon": a.nav_icon,
                "ui_prefix": a.ui_prefix,
                "status": a.status,
                "status_detail": a.status_detail,
            })
        })
        .collect();
    Json(json!({ "apps": apps }))
}

fn settings_error_response(err: SettingsError) -> Response {
    match err {
        SettingsError::Invalid(m) | SettingsError::InvalidUser(m) => {
            (StatusCode::BAD_REQUEST, Json(json!({"error": m}))).into_response()
        }
        SettingsError::Io(m) => {
            log::error!("settings: {m}");
            (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": m}))).into_response()
        }
    }
}

async fn me_settings_get_handler(
    State(s): State<ApiState>,
    Extension(ctx): Extension<AuthContext>,
) -> Response {
    let store = s.settings.clone();
    let username = ctx.username;
    match tokio::task::spawn_blocking(move || store.get(&username)).await {
        Ok(Ok(settings)) => Json(json!({"ok": true, "settings": settings})).into_response(),
        Ok(Err(e)) => settings_error_response(e),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "settings task panicked"})),
        )
            .into_response(),
    }
}

async fn me_settings_patch_handler(
    State(s): State<ApiState>,
    Extension(ctx): Extension<AuthContext>,
    body: axum::body::Bytes,
) -> Response {
    let patch: UserSettingsPatch = match serde_json::from_slice(&body) {
        Ok(p) => p,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": format!("invalid settings JSON: {e}")})),
            )
                .into_response()
        }
    };
    let mut changed_keys = Vec::new();
    if patch.theme.is_some() {
        changed_keys.push("theme");
    }
    if patch.language.is_some() {
        changed_keys.push("language");
    }
    if patch.files_view.is_some() {
        changed_keys.push("files_view");
    }
    if patch.notes_default_share.is_some() {
        changed_keys.push("notes_default_share");
    }
    if patch.notes_default_folder.is_some() {
        changed_keys.push("notes_default_folder");
    }
    let store = s.settings.clone();
    let username = ctx.username.clone();
    match tokio::task::spawn_blocking(move || store.patch(&username, &patch)).await {
        Ok(Ok(settings)) => {
            audit::info(
                &s.bus,
                "core.settings.updated",
                &ctx.username,
                json!({ "keys": changed_keys }),
            );
            Json(json!({"ok": true, "settings": settings})).into_response()
        }
        Ok(Err(e)) => settings_error_response(e),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "settings task panicked"})),
        )
            .into_response(),
    }
}

async fn portal_handler(State(s): State<ApiState>) -> Response {
    if s.users.needs_setup() {
        return (
            StatusCode::FOUND,
            [(axum::http::header::LOCATION, "/setup")],
        )
            .into_response();
    }
    axum::response::Html(PORTAL_HTML).into_response()
}

async fn admin_handler() -> impl IntoResponse {
    axum::response::Html(ADMIN_DASHBOARD_HTML)
}

async fn setup_page_handler(State(s): State<ApiState>) -> Response {
    if !s.users.needs_setup() {
        return (StatusCode::FOUND, [(axum::http::header::LOCATION, "/")]).into_response();
    }
    axum::response::Html(SETUP_HTML).into_response()
}

#[derive(Deserialize)]
struct SetupBody {
    password: String,
}

async fn setup_api_handler(State(s): State<ApiState>, Json(body): Json<SetupBody>) -> Response {
    if !s.users.needs_setup() {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"ok":false,"error":"setup has already been completed"})),
        )
            .into_response();
    }

    if let Err(e) = s.users.complete_setup(&body.password) {
        return (StatusCode::BAD_REQUEST, Json(json!({"ok":false,"error":e}))).into_response();
    }

    audit::info(
        &s.bus,
        "auth.setup_completed",
        "admin",
        json!({ "username": "admin" }),
    );

    match s.users.login("admin", &body.password) {
        Some(sess) => {
            let groups = s.users.groups_for_user(&sess.username);
            let cookie = format!(
                "cc_session={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}",
                sess.token,
                sess.ttl_secs()
            );
            (
                StatusCode::OK,
                [(axum::http::header::SET_COOKIE, cookie)],
                Json(json!({
                    "ok": true,
                    "user": {
                        "username":     sess.username,
                        "display_name": sess.display_name,
                        "groups":       groups,
                    }
                })),
            )
                .into_response()
        }

        None => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"ok":false,"error":"account created but auto-login failed — please log in manually"})),
        )
            .into_response(),
    }
}

async fn bytehive_icon_handler() -> impl IntoResponse {
    (
        [(axum::http::header::CONTENT_TYPE, "image/svg+xml")],
        BYTEHIVE_ICON_SVG,
    )
}

async fn bytehive_logo_full_handler() -> impl IntoResponse {
    (
        [(axum::http::header::CONTENT_TYPE, "image/svg+xml")],
        BYTEHIVE_LOGO_FULL_SVG,
    )
}

async fn app_core_js_handler() -> impl IntoResponse {
    (
        [(axum::http::header::CONTENT_TYPE, "application/javascript; charset=utf-8")],
        APP_CORE_JS,
    )
}

async fn app_ops_js_handler() -> impl IntoResponse {
    (
        [(axum::http::header::CONTENT_TYPE, "application/javascript; charset=utf-8")],
        APP_OPS_JS,
    )
}

async fn app_files_js_handler() -> impl IntoResponse {
    (
        [(axum::http::header::CONTENT_TYPE, "application/javascript; charset=utf-8")],
        APP_FILES_JS,
    )
}

async fn app_notes_js_handler() -> impl IntoResponse {
    (
        [(axum::http::header::CONTENT_TYPE, "application/javascript; charset=utf-8")],
        APP_NOTES_JS,
    )
}

async fn bytehive_icon_32_handler() -> impl IntoResponse {
    (
        [(axum::http::header::CONTENT_TYPE, "image/png")],
        BYTEHIVE_ICON_32_PNG,
    )
}

async fn bytehive_icon_64_handler() -> impl IntoResponse {
    (
        [(axum::http::header::CONTENT_TYPE, "image/png")],
        BYTEHIVE_ICON_64_PNG,
    )
}

async fn static_handler(State(s): State<ApiState>, Path(rel): Path<String>) -> impl IntoResponse {
    if s.web_root.is_empty() {
        return (StatusCode::NOT_FOUND, "no web_root configured").into_response();
    }
    let full = std::path::Path::new(&s.web_root).join(&rel);
    match std::fs::read(&full) {
        Ok(bytes) => (
            [(axum::http::header::CONTENT_TYPE, mime_for_path(&rel))],
            bytes,
        )
            .into_response(),
        Err(_) => (StatusCode::NOT_FOUND, format!("not found: {rel}")).into_response(),
    }
}

async fn core_status_handler(State(s): State<ApiState>) -> impl IntoResponse {
    Json(json!({
        "status": "ok",
        "framework": env!("CARGO_PKG_VERSION"),
        "apps": s.registry.available_app_infos(),
    }))
}

async fn list_apps_handler(State(s): State<ApiState>) -> impl IntoResponse {
    Json(json!({"apps": s.registry.available_app_infos()}))
}

/// Read onboarding completion state from the raw config file.
///
/// * Missing/empty/unparseable config or absent marker: `false`, except
///   legacy installs with a non-empty `[apps]` table are treated as already
///   onboarded.
/// * `onboarding.completed` present as a bool: its value.
pub fn onboarding_completed(config_path: &std::path::Path) -> bool {
    let Ok(raw) = std::fs::read_to_string(config_path) else {
        return false;
    };
    if raw.trim().is_empty() {
        return false;
    }
    let Ok(value) = toml::from_str::<toml::Value>(&raw) else {
        return false;
    };
    if let Some(completed) = value
        .get("onboarding")
        .and_then(|v| v.get("completed"))
        .and_then(|v| v.as_bool())
    {
        return completed;
    }
    value
        .get("apps")
        .and_then(|v| v.as_table())
        .map(|apps| !apps.is_empty())
        .unwrap_or(false)
}

async fn onboarding_get_handler(State(s): State<ApiState>) -> impl IntoResponse {
    let completed = onboarding_completed(s.registry.config_path());
    Json(json!({"completed": completed}))
}

async fn onboarding_complete_handler(
    State(s): State<ApiState>,
    Extension(ctx): Extension<AuthContext>,
) -> Response {
    let store = ConfigStore::new(s.registry.config_path().to_path_buf());
    let result = tokio::task::spawn_blocking(move || {
        store.splice_sections(&["onboarding"], "[onboarding]\ncompleted = true\n")
    })
    .await;
    match result {
        Ok(Ok(())) => {
            audit::info(
                &s.bus,
                "core.onboarding.completed",
                &ctx.username,
                json!({}),
            );
            Json(json!({"ok": true, "completed": true})).into_response()
        }
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
            .into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "task panicked"})),
        )
            .into_response(),
    }
}

async fn list_shares_handler(State(s): State<ApiState>) -> impl IntoResponse {
    Json(json!({"shares": s.shares.shares()}))
}

fn share_error_response(err: ShareError) -> Response {
    let (status, msg) = match err {
        ShareError::NotFound(m) => (StatusCode::NOT_FOUND, m),
        ShareError::Invalid(m) => (StatusCode::BAD_REQUEST, m),
        ShareError::Conflict(m) => (StatusCode::CONFLICT, m),
        ShareError::Io(m) | ShareError::Persist(m) => (StatusCode::INTERNAL_SERVER_ERROR, m),
    };
    (status, Json(json!({"error": msg}))).into_response()
}

async fn get_spaces_handler(State(s): State<ApiState>) -> impl IntoResponse {
    Json(json!({"base_dirs": s.shares.spaces().base_dirs}))
}

#[derive(Deserialize)]
struct UpdateSpacesBody {
    #[serde(default)]
    base_dirs: Vec<String>,
}

async fn put_spaces_handler(
    State(s): State<ApiState>,
    Extension(ctx): Extension<AuthContext>,
    Json(b): Json<UpdateSpacesBody>,
) -> Response {
    match s.shares.set_spaces(b.base_dirs) {
        Ok(spaces) => {
            audit::info(
                &s.bus,
                "core.spaces.updated",
                &ctx.username,
                json!({ "base_dirs": &spaces.base_dirs }),
            );
            Json(json!({
                "ok": true,
                "base_dirs": spaces.base_dirs,
            }))
            .into_response()
        }
        Err(e) => share_error_response(e),
    }
}

#[derive(Deserialize)]
struct CreateShareBody {
    name: String,
    path: String,
    #[serde(default)]
    adopt_id: String,
}

async fn create_share_handler(
    State(s): State<ApiState>,
    Extension(ctx): Extension<AuthContext>,
    Json(b): Json<CreateShareBody>,
) -> Response {
    let owner = ctx.username;
    let adopt_id = b.adopt_id.trim();
    let result = if adopt_id.is_empty() {
        s.shares
            .create_share(&b.name, std::path::Path::new(&b.path), &owner)
    } else {
        s.shares
            .adopt_share_named(adopt_id, &b.name, std::path::Path::new(&b.path), &owner)
    };
    match result {
        Ok(share) => {
            audit::info(
                &s.bus,
                "share.created",
                &owner,
                json!({
                    "share_id": &share.id,
                    "id": &share.id,
                    "name": &share.name,
                    "path": &share.path,
                    "owner": &share.owner,
                }),
            );
            Json(json!({"ok": true, "share": share})).into_response()
        }
        Err(e) => share_error_response(e),
    }
}

async fn delete_share_handler(
    State(s): State<ApiState>,
    Extension(ctx): Extension<AuthContext>,
    Path(id): Path<String>,
) -> Response {
    let Some(share) = s
        .shares
        .get_share(&id)
        .or_else(|| s.shares.share_by_name(&id))
    else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "share not found"})),
        )
            .into_response();
    };
    match s.shares.delete_share(&share.id) {
        Ok(removed) => {
            audit::info(
                &s.bus,
                "share.deleted",
                &ctx.username,
                json!({
                    "share_id": &removed.id,
                    "id": &removed.id,
                    "name": &removed.name,
                }),
            );
            Json(json!({"ok": true, "share": removed})).into_response()
        }
        Err(e) => share_error_response(e),
    }
}

async fn framework_config_get_handler(State(s): State<ApiState>) -> Response {
    let reg = Arc::clone(&s.registry);
    match tokio::task::spawn_blocking(move || reg.framework_section()).await {
        Ok(Ok(f)) => Json(json!({
            "config": {
                "http_addr": f.http_addr,
                "web_root": f.web_root,
                "log_level": f.log_level,
                "http_token_set": !f.http_token.is_empty(),
            }
        }))
        .into_response(),
        Ok(Err(e)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": e.to_string()})),
        )
            .into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "task panicked"})),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct UpdateFrameworkConfigBody {
    http_addr: String,
    #[serde(default)]
    web_root: String,
    #[serde(default)]
    log_level: String,
    #[serde(default)]
    http_token: Option<String>,
}

async fn framework_config_put_handler(
    State(s): State<ApiState>,
    Extension(ctx): Extension<AuthContext>,
    Json(b): Json<UpdateFrameworkConfigBody>,
) -> Response {
    let mut section = FrameworkSection {
        http_addr: b.http_addr,
        http_token: b.http_token.clone().unwrap_or_default(),
        web_root: b.web_root,
        log_level: b.log_level,
    }
    .normalized();

    if let Err(e) = section.validate() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": e.to_string()})),
        )
            .into_response();
    }

    let requested_token = b.http_token;
    let reg = Arc::clone(&s.registry);
    let result = tokio::task::spawn_blocking(
        move || -> Result<(FrameworkSection, bool), (StatusCode, String)> {
            let existing = reg.framework_section();
            let http_token_changed = match (&requested_token, &existing) {
                (Some(t), Ok(ex)) => t != &ex.http_token,
                (Some(t), Err(_)) => !t.is_empty(),
                (None, _) => false,
            };
            if requested_token.is_none() {
                let existing = existing.map_err(|e| {
                    (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
                })?;
                section.http_token = existing.http_token;
                section
                    .validate()
                    .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
            }
            reg.update_framework_config(&section)
                .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
            Ok((section, http_token_changed))
        },
    )
    .await;

    match result {
        Ok(Ok((section, http_token_changed))) => {
            audit::info(
                &s.bus,
                "core.framework.config_updated",
                &ctx.username,
                json!({
                    "http_addr": section.http_addr,
                    "web_root": section.web_root,
                    "log_level": section.log_level,
                    "http_token_changed": http_token_changed,
                }),
            );
            Json(json!({
                "ok": true,
                "message": "Saved. Restart the server to apply."
            }))
            .into_response()
        }
        Ok(Err((status, msg))) => {
            (status, Json(json!({"error": msg}))).into_response()
        }
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "task panicked"})),
        )
            .into_response(),
    }
}

const MAX_SHARE_FOLDER_DEPTH: usize = 16;
const MAX_SHARE_FOLDERS: usize = 500;

/// Recursively collect directories under a share (relative paths, forward
/// slashes), skipping `.bh_filesync`, symlinks/non-directories, and non-UTF-8
/// names. Unreadable subdirectories are skipped; the root listing is handled
/// by the caller.
fn collect_share_folders(
    safe: &SafeRoot,
    dir_rel: Option<&RelPath>,
    depth: usize,
    out: &mut Vec<(String, String)>,
) {
    if depth >= MAX_SHARE_FOLDER_DEPTH || out.len() >= MAX_SHARE_FOLDERS {
        return;
    }
    let listing = match dir_rel {
        Some(rel) => safe.read_dir(rel),
        None => safe.read_dir_root(),
    };
    let listing = match listing {
        Ok(l) => l,
        Err(_) => return,
    };
    for entry in listing {
        if out.len() >= MAX_SHARE_FOLDERS {
            break;
        }
        if entry.kind != EntryKind::Dir {
            continue;
        }
        let Some(name) = entry.name.to_str().map(str::to_string) else {
            continue;
        };
        if name == ".bh_filesync" {
            continue;
        }
        let joined = match dir_rel {
            Some(base) => format!("{}/{}", base.to_string_lossy(), name),
            None => name.clone(),
        };
        let Ok(rel) = RelPath::parse(&joined) else {
            continue;
        };
        let path = rel.to_string_lossy();
        out.push((name, path));
        collect_share_folders(safe, Some(&rel), depth + 1, out);
    }
}

async fn list_share_folders_handler(
    State(s): State<ApiState>,
    Path(id): Path<String>,
) -> Response {
    let Some(share) = s
        .shares
        .get_share(&id)
        .or_else(|| s.shares.share_by_name(&id))
    else {
        return (
            StatusCode::NOT_FOUND,
            Json(json!({"error": "share not found"})),
        )
            .into_response();
    };
    let safe = match SafeRoot::open(std::path::Path::new(&share.path)) {
        Ok(safe) => safe,
        Err(_) => {
            return (
                StatusCode::NOT_FOUND,
                Json(json!({"error": "share root unavailable"})),
            )
                .into_response();
        }
    };
    let mut folders: Vec<(String, String)> = Vec::new();
    collect_share_folders(&safe, None, 0, &mut folders);
    folders.sort_by(|a, b| a.1.cmp(&b.1));
    let folders: Vec<_> = folders
        .into_iter()
        .map(|(name, path)| json!({"name": name, "path": path}))
        .collect();
    Json(json!({
        "share_id": share.id,
        "name": share.name,
        "folders": folders,
    }))
    .into_response()
}

async fn app_info_handler(State(s): State<ApiState>, Path(name): Path<String>) -> Response {
    match s.registry.available_app_info(&name) {
        Some(i) => Json(i).into_response(),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({"error": format!("'{name}' not found")})),
        )
            .into_response(),
    }
}

#[derive(Deserialize)]
struct UpdateConfigBody {
    toml: String,
}

async fn update_config_handler(
    State(s): State<ApiState>,
    Extension(ctx): Extension<AuthContext>,
    Path(name): Path<String>,
    Json(b): Json<UpdateConfigBody>,
) -> Response {
    match s.registry.update_config(&name, &b.toml) {
        Ok(()) => {
            audit::info(
                &s.bus,
                "core.app.config_updated",
                &ctx.username,
                json!({ "app": &name }),
            );
            Json(json!({"ok":true,"message":"Saved. Restart to apply."})).into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":e.to_string()})),
        )
            .into_response(),
    }
}

async fn delete_app_config_handler(
    State(s): State<ApiState>,
    Extension(ctx): Extension<AuthContext>,
    Path(name): Path<String>,
) -> Response {
    match s.registry.clear_app_config(&name) {
        Ok(()) => {
            audit::info(
                &s.bus,
                "core.app.config_removed",
                &ctx.username,
                json!({ "app": &name }),
            );
            Json(json!({"ok":true})).into_response()
        }
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":e.to_string()})),
        )
            .into_response(),
    }
}

async fn start_app_handler(
    State(s): State<ApiState>,
    Extension(ctx): Extension<AuthContext>,
    Path(name): Path<String>,
) -> Response {
    let reg = Arc::clone(&s.registry);
    let app_name = name.clone();
    match tokio::task::spawn_blocking(move || reg.start_app(&app_name)).await {
        Ok(Ok(())) => {
            audit::info(
                &s.bus,
                "core.app.started",
                &ctx.username,
                json!({ "app": &name }),
            );
            Json(json!({"ok":true})).into_response()
        }
        Ok(Err(e)) => {
            let message = e.to_string();
            audit::warn(
                &s.bus,
                "core.app.failed",
                &ctx.username,
                json!({ "app": &name, "error": &message }),
            );
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": message})),
            )
                .into_response()
        }
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error":"task panicked"})),
        )
            .into_response(),
    }
}

async fn stop_app_handler(
    State(s): State<ApiState>,
    Extension(ctx): Extension<AuthContext>,
    Path(name): Path<String>,
) -> Response {
    let reg = Arc::clone(&s.registry);
    let app_name = name.clone();
    match tokio::task::spawn_blocking(move || reg.stop_app(&app_name)).await {
        Ok(Ok(())) => {
            audit::info(
                &s.bus,
                "core.app.stopped",
                &ctx.username,
                json!({ "app": &name }),
            );
            Json(json!({"ok":true})).into_response()
        }
        Ok(Err(e)) => {
            let message = e.to_string();
            audit::warn(
                &s.bus,
                "core.app.failed",
                &ctx.username,
                json!({ "app": &name, "error": &message }),
            );
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": message})),
            )
                .into_response()
        }
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error":"task panicked"})),
        )
            .into_response(),
    }
}

async fn restart_app_handler(
    State(s): State<ApiState>,
    Extension(ctx): Extension<AuthContext>,
    Path(name): Path<String>,
) -> Response {
    let reg = Arc::clone(&s.registry);
    let app_name = name.clone();
    match tokio::task::spawn_blocking(move || reg.restart_app(&app_name)).await {
        Ok(Ok(())) => {
            audit::info(
                &s.bus,
                "core.app.restarted",
                &ctx.username,
                json!({ "app": &name }),
            );
            Json(json!({"ok":true})).into_response()
        }
        Ok(Err(e)) => {
            let message = e.to_string();
            audit::warn(
                &s.bus,
                "core.app.failed",
                &ctx.username,
                json!({ "app": &name, "error": &message }),
            );
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": message})),
            )
                .into_response()
        }
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error":"task panicked"})),
        )
            .into_response(),
    }
}

async fn logs_events_handler(
    State(s): State<ApiState>,
    OriginalUri(uri): OriginalUri,
) -> Response {
    let query = match EventsQuery::from_params(&crate::log_query::parse_params(uri.query())) {
        Ok(q) => q,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({"error": e}))).into_response(),
    };
    let reg = Arc::clone(&s.registry);
    match tokio::task::spawn_blocking(move || {
        let fw = reg.current_framework_config();
        let root = crate::logging::resolve_log_dir(&fw.logging);
        crate::log_query::query_events(&root, &query)
    })
    .await
    {
        Ok(page) => Json(page).into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "log query task panicked"})),
        )
            .into_response(),
    }
}

async fn logs_server_handler(
    State(s): State<ApiState>,
    OriginalUri(uri): OriginalUri,
) -> Response {
    let query = match ServerQuery::from_params(&crate::log_query::parse_params(uri.query())) {
        Ok(q) => q,
        Err(e) => return (StatusCode::BAD_REQUEST, Json(json!({"error": e}))).into_response(),
    };
    let reg = Arc::clone(&s.registry);
    match tokio::task::spawn_blocking(move || {
        let fw = reg.current_framework_config();
        let root = crate::logging::resolve_log_dir(&fw.logging);
        crate::log_query::query_server(&root, &query)
    })
    .await
    {
        Ok(Ok(page)) => Json(page).into_response(),
        Ok(Err(e)) => (StatusCode::BAD_REQUEST, Json(json!({"error": e}))).into_response(),
        Err(_) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": "log query task panicked"})),
        )
            .into_response(),
    }
}

async fn events_handler(
    State(s): State<ApiState>,
) -> Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>> {
    let rx = s.bus.sub("*");
    let (tx, rx_tok) = tokio::sync::mpsc::unbounded_channel::<Arc<BusMessage>>();
    std::thread::Builder::new()
        .name("sse-bridge".into())
        .spawn(move || {
            for msg in rx {
                if tx.send(msg).is_err() {
                    break;
                }
            }
        })
        .ok();
    let stream = UnboundedReceiverStream::new(rx_tok).map(|msg: Arc<BusMessage>| {
        let data = json!({
            "id": msg.id, "source": msg.source,
            "topic": msg.topic, "payload": msg.payload,
            "ts": msg.timestamp_ms,
        })
        .to_string();
        Ok::<_, Infallible>(Event::default().data(data))
    });
    Sse::new(stream).keep_alive(KeepAlive::default())
}

async fn user_events_handler(
    State(s): State<ApiState>,
    Extension(auth): Extension<AuthContext>,
) -> Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>> {
    let rx = s
        .bus
        .subscribe("*", crate::user_events::USER_EVENTS_QUEUE_DEPTH);
    let (tx, rx_tok) =
        tokio::sync::mpsc::unbounded_channel::<(Arc<BusMessage>, serde_json::Value)>();
    let shares = Arc::clone(&s.shares);
    std::thread::Builder::new()
        .name("user-sse-bridge".into())
        .spawn(move || {
            for msg in rx {
                if let Some(payload) =
                    crate::user_events::visible_share_event(&shares, &auth, &msg)
                {
                    if tx.send((msg, payload)).is_err() {
                        break;
                    }
                }
            }
        })
        .ok();
    let stream = UnboundedReceiverStream::new(rx_tok).map(
        |(msg, payload): (Arc<BusMessage>, serde_json::Value)| {
            let data = json!({
                "id": msg.id,
                "source": msg.source,
                "topic": msg.topic,
                "payload": payload,
                "ts": msg.timestamp_ms,
            })
            .to_string();
            Ok::<_, Infallible>(Event::default().data(data))
        },
    );
    Sse::new(stream).keep_alive(KeepAlive::default())
}

async fn list_users_handler(State(s): State<ApiState>) -> impl IntoResponse {
    let users: Vec<serde_json::Value> = s
        .users
        .list_users()
        .into_iter()
        .map(|u| {
            json!({
                "username":     u.username,
                "display_name": u.display_name,
                "groups":       s.users.groups_for_user(&u.username),
            })
        })
        .collect();
    Json(json!({"users": users}))
}

#[derive(Deserialize)]
struct CreateUserBody {
    username: String,
    password: String,
    #[serde(default)]
    display_name: String,

    #[serde(default)]
    groups: Vec<String>,
}

async fn create_user_handler(
    State(s): State<ApiState>,
    Extension(ctx): Extension<AuthContext>,
    Json(b): Json<CreateUserBody>,
) -> Response {
    let display_name = b.display_name.clone();
    let entry = UserEntry {
        username: b.username.clone(),
        password_hash: UserStore::hash_password(&b.password),
        display_name: b.display_name,
    };
    if let Err(e) = s.users.add_user(entry) {
        return (StatusCode::CONFLICT, Json(json!({"error":e}))).into_response();
    }

    let target_groups = if b.groups.is_empty() {
        vec!["user".to_string()]
    } else {
        b.groups
    };
    for group in &target_groups {
        if let Err(e) = s.users.add_member_to_group(group, &b.username) {
            log::warn!("create_user: add to group '{group}': {e}");
        }
    }
    let groups = s.users.groups_for_user(&b.username);
    audit::info(
        &s.bus,
        "core.user.created",
        &ctx.username,
        json!({
            "username": &b.username,
            "display_name": &display_name,
            "groups": groups,
        }),
    );
    Json(json!({"ok":true})).into_response()
}

#[derive(Deserialize)]
pub struct UpdateUserBody {
    pub display_name: Option<String>,
    pub password: Option<String>,
}

async fn update_user_handler(
    State(s): State<ApiState>,
    Extension(ctx): Extension<AuthContext>,
    Path(username): Path<String>,
    Json(b): Json<UpdateUserBody>,
) -> Response {
    let display_name_changed = match &b.display_name {
        Some(new_name) => s
            .users
            .list_users()
            .into_iter()
            .find(|u| u.username == username)
            .map(|u| u.display_name != *new_name)
            .unwrap_or(false),
        None => false,
    };
    let password_changed = b.password.is_some();
    match s
        .users
        .update_user(&username, b.display_name, b.password.as_deref())
    {
        Ok(()) => {
            audit::info(
                &s.bus,
                "core.user.updated",
                &ctx.username,
                json!({
                    "username": &username,
                    "display_name_changed": display_name_changed,
                    "password_changed": password_changed,
                }),
            );
            Json(json!({"ok":true})).into_response()
        }
        Err(e) => (StatusCode::NOT_FOUND, Json(json!({"error":e}))).into_response(),
    }
}

async fn delete_user_handler(
    State(s): State<ApiState>,
    Extension(ctx): Extension<AuthContext>,
    Path(username): Path<String>,
) -> Response {
    match s.users.remove_user(&username) {
        Ok(()) => {
            // Cascade: remove user grants + reassign owned shares to admin.
            if let Err(e) = s.shares.remove_user_cascade(&username) {
                log::error!("delete_user cascade for '{username}': {e}");
            }
            // Filesync clears KnownClient.bound_user on this event.
            audit::info(
                &s.bus,
                "core.user.deleted",
                &ctx.username,
                json!({ "username": &username }),
            );
            Json(json!({"ok":true})).into_response()
        }
        Err(e) => (StatusCode::NOT_FOUND, Json(json!({"error":e}))).into_response(),
    }
}

async fn list_groups_handler(State(s): State<ApiState>) -> impl IntoResponse {
    Json(json!({"groups": s.users.list_groups()}))
}

#[derive(Deserialize)]
struct CreateGroupBody {
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    members: Vec<String>,
}

async fn create_group_handler(
    State(s): State<ApiState>,
    Extension(ctx): Extension<AuthContext>,
    Json(b): Json<CreateGroupBody>,
) -> Response {
    let group = Group {
        name: b.name,
        description: b.description,
        members: b.members,
    };
    let payload = json!({
        "name": &group.name,
        "description": &group.description,
        "members": &group.members,
    });
    match s.users.add_group(group) {
        Ok(()) => {
            audit::info(&s.bus, "core.group.created", &ctx.username, payload);
            Json(json!({"ok":true})).into_response()
        }
        Err(e) => (StatusCode::CONFLICT, Json(json!({"error":e}))).into_response(),
    }
}

async fn delete_group_handler(
    State(s): State<ApiState>,
    Extension(ctx): Extension<AuthContext>,
    Path(name): Path<String>,
) -> Response {
    match s.users.remove_group(&name) {
        Ok(()) => {
            if let Err(e) = s.shares.remove_group_cascade(&name) {
                log::error!("delete_group cascade for '{name}': {e}");
            }
            audit::info(
                &s.bus,
                "core.group.deleted",
                &ctx.username,
                json!({ "name": &name }),
            );
            Json(json!({"ok":true})).into_response()
        }
        Err(e) => (StatusCode::NOT_FOUND, Json(json!({"error":e}))).into_response(),
    }
}

async fn add_member_handler(
    State(s): State<ApiState>,
    Extension(ctx): Extension<AuthContext>,
    Path((group, username)): Path<(String, String)>,
) -> Response {
    match s.users.add_member_to_group(&group, &username) {
        Ok(()) => {
            audit::info(
                &s.bus,
                "core.group.member_added",
                &ctx.username,
                json!({ "group": &group, "username": &username }),
            );
            Json(json!({"ok":true})).into_response()
        }
        Err(e) => (StatusCode::NOT_FOUND, Json(json!({"error":e}))).into_response(),
    }
}

async fn remove_member_handler(
    State(s): State<ApiState>,
    Extension(ctx): Extension<AuthContext>,
    Path((group, username)): Path<(String, String)>,
) -> Response {
    match s.users.remove_member_from_group(&group, &username) {
        Ok(()) => {
            audit::info(
                &s.bus,
                "core.group.member_removed",
                &ctx.username,
                json!({ "group": &group, "username": &username }),
            );
            Json(json!({"ok":true})).into_response()
        }
        Err(e) => (StatusCode::NOT_FOUND, Json(json!({"error":e}))).into_response(),
    }
}

async fn list_apikeys_handler(State(s): State<ApiState>) -> impl IntoResponse {
    Json(json!({"api_keys": s.users.list_api_keys()}))
}

#[derive(Deserialize)]
struct CreateApiKeyBody {
    name: String,
    #[serde(default)]
    as_user: String,
    expires_ms: Option<u64>,
}

async fn create_apikey_handler(
    State(s): State<ApiState>,
    Extension(ctx): Extension<AuthContext>,
    Json(b): Json<CreateApiKeyBody>,
) -> Response {
    if b.as_user.trim().is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error":"as_user must be a non-empty user label"})),
        )
            .into_response();
    }
    let key_name = b.name.clone();
    let as_user = b.as_user.trim().to_string();
    let expires_ms = b.expires_ms;
    match s.users.create_api_key(b.name, b.as_user, b.expires_ms) {
        Ok(key) => {
            audit::info(
                &s.bus,
                "security.apikey.created",
                &ctx.username,
                json!({
                    "name": &key_name,
                    "as_user": &as_user,
                    "expires_ms": expires_ms,
                }),
            );
            Json(
                json!({"ok":true,"key":key,"note":"Store this value — it will not be shown again."}),
            )
            .into_response()
        }
        Err(e) => (StatusCode::CONFLICT, Json(json!({"error":e}))).into_response(),
    }
}

async fn revoke_apikey_handler(
    State(s): State<ApiState>,
    Extension(ctx): Extension<AuthContext>,
    Path(name): Path<String>,
) -> Response {
    match s.users.revoke_api_key(&name) {
        Ok(()) => {
            audit::info(
                &s.bus,
                "security.apikey.revoked",
                &ctx.username,
                json!({ "name": &name }),
            );
            Json(json!({"ok":true})).into_response()
        }
        Err(e) => (StatusCode::NOT_FOUND, Json(json!({"error":e}))).into_response(),
    }
}

async fn export_config_handler(State(s): State<ApiState>) -> impl IntoResponse {
    let out = render_export_config(&s.users);
    (
        StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            "text/plain; charset=utf-8",
        )],
        out,
    )
}

fn render_export_config(users: &UserStore) -> String {
    let mut out = String::new();
    for u in users.list_users() {
        out.push_str(&format!(
            "[[users]]\nusername = {:?}\npassword_hash = {:?}\ndisplay_name = {:?}\n\n",
            u.username, u.password_hash, u.display_name
        ));
    }
    for g in users.list_groups() {
        let members: Vec<String> = g.members.iter().map(|m| format!("{:?}", m)).collect();
        out.push_str(&format!(
            "[[groups]]\nname = {:?}\ndescription = {:?}\nmembers = [{}]\n\n",
            g.name,
            g.description,
            members.join(", ")
        ));
    }
    for k in users.list_api_keys() {
        out.push_str(&format!(
            "[[api_keys]]\nname = {:?}\nas_user = {:?}\ncreated_at = {}\n",
            k.name, k.as_user, k.created_at
        ));
        if let Some(exp) = k.expires_ms {
            out.push_str(&format!("expires_ms = {exp}\n"));
        }
        out.push_str("# key value omitted for security — manage via admin panel\n\n");
    }

    // Non-auth sections: shares, grants and [spaces] base_dirs.
    let raw = users.raw_config_snapshot();
    let cfg: crate::config::FrameworkConfig = match toml::from_str(&raw) {
        Ok(c) => c,
        Err(e) => {
            if !raw.trim().is_empty() {
                log::warn!("config export: cannot parse config snapshot: {e}");
            }
            crate::config::FrameworkConfig::default()
        }
    };
    let extra = crate::config_store::serialize_shares_grants(&cfg.shares, &cfg.grants, &cfg.spaces);
    if !extra.trim().is_empty() {
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&extra);
        if !out.ends_with('\n') {
            out.push('\n');
        }
    }
    out
}

async fn share_handler(
    State(s): State<ApiState>,
    Path(token): Path<String>,
    req: Request,
) -> Response {
    dispatch_to_registry(s, req, Some(format!("/api/filebrowser/s/{token}")), None).await
}

async fn proxy_handler(
    State(s): State<ApiState>,
    OriginalUri(original_uri): OriginalUri,
    req: Request,
) -> Response {
    let full_path = original_uri.path().to_string();

    let auth_ctx = req.extensions().get::<AuthContext>().cloned();
    dispatch_to_registry(s, req, Some(full_path), auth_ctx).await
}

async fn dispatch_to_registry(
    s: ApiState,
    req: Request,
    path_override: Option<String>,
    auth: Option<AuthContext>,
) -> Response {
    let method = req.method().to_string();
    let uri = req.uri().clone();
    let path = path_override.unwrap_or_else(|| uri.path().to_string());
    let query = uri.query().unwrap_or("").to_string();
    let mut headers = HashMap::new();
    for (k, v) in req.headers() {
        if let Ok(v) = v.to_str() {
            headers.insert(k.to_string().to_lowercase(), v.to_string());
        }
    }
    let body = axum::body::to_bytes(req.into_body(), 512 * 1024 * 1024)
        .await
        .map(|b| b.to_vec())
        .unwrap_or_default();

    let http_req = HttpRequest {
        method: method.clone(),
        path: path.clone(),
        query,
        headers,
        body,
        auth,
    };
    let body_len = http_req.body.len();
    let registry = Arc::clone(&s.registry);
    let start = std::time::Instant::now();
    log::info!(
        "dispatch_to_registry start {} {} body_bytes={}",
        method,
        path,
        body_len
    );
    // `route_http` is synchronous and may do blocking fs/zip work. Offload it
    // so the async workers stay responsive; without this a large folder zip
    // blocks the runtime and the reverse proxy returns 504 while still
    // waiting on the buffered response.
    let resp = match tokio::task::spawn_blocking(move || registry.route_http(&http_req)).await
    {
        Ok(r) => r,
        Err(e) => {
            log::error!(
                "dispatch_to_registry panic {} {} elapsed_ms={} error={e}",
                method,
                path,
                start.elapsed().as_millis()
            );
            HttpResponse::internal_error("handler panicked")
        }
    };
    log::info!(
        "dispatch_to_registry done {} {} status={} body_bytes={} elapsed_ms={}",
        method,
        path,
        resp.status,
        resp.body.len(),
        start.elapsed().as_millis()
    );

    let mut builder = Response::builder()
        .status(resp.status)
        .header("content-type", &resp.content_type);
    for (k, v) in &resp.headers {
        builder = builder.header(k.as_str(), v.as_str());
    }
    builder
        .body(Body::from(resp.body))
        .unwrap_or_else(|_| Response::new(Body::empty()))
}

pub fn parse_cookie<'a>(header: &'a str, name: &str) -> Option<&'a str> {
    for part in header.split(';') {
        let part = part.trim();
        if let Some(rest) = part.strip_prefix(name) {
            let val = rest.trim_start_matches('=').trim();
            if !val.is_empty() {
                return Some(val);
            }
        }
    }
    None
}

pub fn urlencoded(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'A'..='Z' | 'a'..='z' | '0'..='9' | '-' | '_' | '.' | '~' | '/' => c.to_string(),
            c => format!("%{:02X}", c as u32),
        })
        .collect()
}

pub fn mime_for_path(path: &str) -> &'static str {
    let path_lower = path.to_ascii_lowercase();

    if path_lower.ends_with(".html") || path_lower.ends_with(".htm") {
        "text/html; charset=utf-8"
    } else if path_lower.ends_with(".js") || path_lower.ends_with(".mjs") {
        "application/javascript"
    } else if path_lower.ends_with(".css") {
        "text/css"
    } else if path_lower.ends_with(".json") {
        "application/json"
    } else if path_lower.ends_with(".txt") || path_lower.ends_with(".text") {
        "text/plain"
    } else if path_lower.ends_with(".png") {
        "image/png"
    } else if path_lower.ends_with(".jpg") || path_lower.ends_with(".jpeg") {
        "image/jpeg"
    } else if path_lower.ends_with(".gif") {
        "image/gif"
    } else if path_lower.ends_with(".webp") {
        "image/webp"
    } else if path_lower.ends_with(".svg") {
        "image/svg+xml"
    } else if path_lower.ends_with(".ico") {
        "image/x-icon"
    } else if path_lower.ends_with(".woff") {
        "font/woff"
    } else if path_lower.ends_with(".woff2") {
        "font/woff2"
    } else if path_lower.ends_with(".ttf") {
        "font/ttf"
    } else if path_lower.ends_with(".otf") {
        "font/otf"
    } else if path_lower.ends_with(".mp4") || path_lower.ends_with(".m4v") {
        "video/mp4"
    } else if path_lower.ends_with(".webm") {
        "video/webm"
    } else if path_lower.ends_with(".mp3") {
        "audio/mpeg"
    } else if path_lower.ends_with(".wav") {
        "audio/wav"
    } else if path_lower.ends_with(".ogg") || path_lower.ends_with(".oga") {
        "audio/ogg"
    } else if path_lower.ends_with(".pdf") {
        "application/pdf"
    } else if path_lower.ends_with(".zip") {
        "application/zip"
    } else if path_lower.ends_with(".tar.gz") || path_lower.ends_with(".tgz") {
        "application/gzip"
    } else if path_lower.ends_with(".gz") || path_lower.ends_with(".gzip") {
        "application/gzip"
    } else if path_lower.ends_with(".tar") {
        "application/x-tar"
    } else if path_lower.ends_with(".rar") {
        "application/x-rar-compressed"
    } else if path_lower.ends_with(".doc") {
        "application/msword"
    } else if path_lower.ends_with(".docx") {
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    } else if path_lower.ends_with(".xls") {
        "application/vnd.ms-excel"
    } else if path_lower.ends_with(".xlsx") {
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    } else {
        "application/octet-stream"
    }
}

#[cfg(test)]
#[path = "../tests/unit/unit_test_http_export.rs"]
mod export_tests;

#[cfg(test)]
#[path = "../tests/unit/unit_test_http_router.rs"]
mod router_tests;
