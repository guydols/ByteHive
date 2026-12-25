use crate::audit;
use crate::bus::{BusMessage, BusReceiver, MessageBus};
use crate::config::FrameworkSection;
use crate::config_store::ConfigStore;
use crate::log_query::{EventsQuery, ServerQuery};
use crate::html::{
    ADMIN_DASHBOARD_HTML, APP_CORE_JS, APP_FILES_JS, APP_NOTES_JS, APP_OPS_JS,
    BYTEHIVE_ICON_32_PNG, BYTEHIVE_ICON_64_PNG, PORTAL_HTML, SETUP_HTML,
};
use crate::ratelimit::{
    AttemptLimiter, LOGIN_IP_MAX_ATTEMPTS, LOGIN_IP_WINDOW_MS, LOGIN_MAX_ATTEMPTS, LOGIN_WINDOW_MS,
};
use crate::registry::AppRegistry;
use crate::safefs::{EntryKind, RelPath, SafeRoot};
use crate::settings::{SettingsError, SettingsStore, UserSettingsPatch};
use crate::shares::{ShareError, ShareStore};
use crate::users::{AuthContext, AuthMethod, Group, UserEntry, UserStore};

use axum::{
    body::Body,
    extract::{ConnectInfo, OriginalUri, Path, Request, State},
    http::{HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse, Response,
    },
    routing::{delete, get, post, put},
    Extension, Json, Router,
};
use futures_util::stream::{self, BoxStream};
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio_stream::wrappers::UnboundedReceiverStream;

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

const STREAM_CHUNK_SIZE: usize = 64 * 1024;

/// Streaming HTTP response body backed by a file. Created through
/// [`HttpResponse::streaming_file`] and turned into an axum body stream by the
/// dispatcher.
pub struct HttpStream {
    inner: BoxStream<'static, Result<axum::body::Bytes, std::io::Error>>,
}

impl std::fmt::Debug for HttpStream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<stream>")
    }
}

struct StreamDebugMarker;
impl std::fmt::Debug for StreamDebugMarker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<stream>")
    }
}

impl HttpStream {
    fn from_file(file: std::fs::File, length: Option<u64>) -> Self {
        let file = tokio::fs::File::from_std(file);
        struct State {
            file: tokio::fs::File,
            remaining: Option<u64>,
            done: bool,
        }
        let state = State {
            file,
            remaining: length,
            done: false,
        };
        let stream = stream::unfold(state, |mut state| async move {
            use tokio::io::AsyncReadExt;
            if state.done {
                return None;
            }
            if state.remaining == Some(0) {
                return None;
            }
            let to_read = match state.remaining {
                Some(rem) => rem.min(STREAM_CHUNK_SIZE as u64) as usize,
                None => STREAM_CHUNK_SIZE,
            };
            let mut buf = vec![0u8; to_read];
            match state.file.read(&mut buf).await {
                Ok(0) => {
                    state.done = true;
                    if state.remaining.map(|r| r > 0).unwrap_or(false) {
                        Some((
                            Err(std::io::Error::new(
                                std::io::ErrorKind::UnexpectedEof,
                                "file ended before declared content length",
                            )),
                            state,
                        ))
                    } else {
                        None
                    }
                }
                Ok(n) => {
                    buf.truncate(n);
                    if let Some(rem) = state.remaining.as_mut() {
                        *rem = rem.saturating_sub(n as u64);
                    }
                    Some((Ok(axum::body::Bytes::from(buf)), state))
                }
                Err(e) => {
                    state.done = true;
                    Some((Err(e), state))
                }
            }
        });
        Self {
            inner: Box::pin(stream),
        }
    }

    /// Consume the stream as a boxed stream suitable for `Body::from_stream`.
    pub fn into_stream(
        self,
    ) -> BoxStream<'static, Result<axum::body::Bytes, std::io::Error>> {
        self.inner
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DispositionKind {
    Inline,
    Attachment,
}

impl DispositionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            DispositionKind::Inline => "inline",
            DispositionKind::Attachment => "attachment",
        }
    }
}

/// Build an ASCII-only Content-Disposition header value with an RFC 5987
/// UTF-8 `filename*` parameter and a sanitized quoted `filename` fallback.
pub fn content_disposition(kind: DispositionKind, filename: &str) -> String {
    let ascii_name = sanitize_disposition_filename(filename);
    let encoded = percent_encode_rfc5987(filename);
    format!(
        "{}; filename=\"{}\"; filename*=UTF-8''{}",
        kind.as_str(),
        ascii_name,
        encoded
    )
}

fn sanitize_disposition_filename(filename: &str) -> String {
    if filename.is_empty() {
        return "download".to_string();
    }
    let mut out = String::new();
    for ch in filename.chars() {
        let c = if ch.is_ascii() {
            let b = ch as u8;
            if (0x20..=0x7e).contains(&b) && ch != '"' && ch != '\\' && ch != '/' {
                ch
            } else {
                '_'
            }
        } else {
            '_'
        };
        out.push(c);
        // Cap the fallback at ~200 bytes; it is pure ASCII so chars == bytes.
        if out.len() >= 200 {
            break;
        }
    }
    if out.is_empty() {
        "download".to_string()
    } else {
        out
    }
}

fn percent_encode_rfc5987(filename: &str) -> String {
    fn attr_char(b: u8) -> bool {
        matches!(
            b,
            b'A'..=b'Z'
                | b'a'..=b'z'
                | b'0'..=b'9'
                | b'!'
                | b'#'
                | b'$'
                | b'&'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
    }
    let source = if filename.is_empty() {
        "download"
    } else {
        filename
    };
    let mut out = String::with_capacity(source.len());
    for &b in source.as_bytes() {
        if attr_char(b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

pub struct HttpResponse {
    pub status: u16,
    pub content_type: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
    /// Optional streaming body. Must be mutually exclusive with non-empty
    /// `body`.
    pub stream: Option<HttpStream>,
}

impl std::fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut d = f.debug_struct("HttpResponse");
        d.field("status", &self.status)
            .field("content_type", &self.content_type)
            .field("headers", &self.headers)
            .field("body", &self.body);
        match &self.stream {
            Some(_) => {
                d.field("stream", &StreamDebugMarker);
            }
            None => {
                d.field("stream", &Option::<StreamDebugMarker>::None);
            }
        }
        d.finish()
    }
}

impl HttpResponse {
    /// Construct a buffered response from raw parts.
    pub fn raw(
        status: u16,
        content_type: impl Into<String>,
        headers: HashMap<String, String>,
        body: Vec<u8>,
    ) -> Self {
        Self {
            status,
            content_type: content_type.into(),
            headers,
            body,
            stream: None,
        }
    }

    /// Construct a streaming response backed by an already-positioned file.
    /// When `length` is `Some`, at most that many bytes are streamed and a
    /// `content-length` header is emitted (replacing any existing one).
    pub fn streaming_file(
        status: u16,
        content_type: impl Into<String>,
        mut headers: HashMap<String, String>,
        file: std::fs::File,
        length: Option<u64>,
    ) -> Self {
        if let Some(len) = length {
            let existing_keys: Vec<String> = headers
                .keys()
                .filter(|k| k.eq_ignore_ascii_case("content-length"))
                .cloned()
                .collect();
            for key in existing_keys {
                headers.remove(&key);
            }
            headers.insert("content-length".to_string(), len.to_string());
        }
        Self {
            status,
            content_type: content_type.into(),
            headers,
            body: Vec::new(),
            stream: Some(HttpStream::from_file(file, length)),
        }
    }

    /// Collect the entire response body, buffered or streaming, failing if it
    /// would exceed `max_bytes`.
    pub async fn collect_body(mut self, max_bytes: u64) -> std::io::Result<Vec<u8>> {
        if let Some(stream) = self.stream.take() {
            if !self.body.is_empty() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "response has both buffered body and stream",
                ));
            }
            let mut out = Vec::new();
            let mut stream = stream.into_stream();
            while let Some(chunk) = stream.next().await {
                let chunk = chunk?;
                let new_len = (out.len() as u64).saturating_add(chunk.len() as u64);
                if new_len > max_bytes {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "response body exceeds limit",
                    ));
                }
                out.extend_from_slice(&chunk);
            }
            Ok(out)
        } else {
            if self.body.len() as u64 > max_bytes {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "response body exceeds limit",
                ));
            }
            Ok(self.body)
        }
    }

    pub fn ok_json(value: impl serde::Serialize) -> Self {
        let body = serde_json::to_vec_pretty(&value).unwrap_or_default();
        Self {
            status: 200,
            content_type: "application/json; charset=utf-8".into(),
            headers: HashMap::new(),
            body,
            stream: None,
        }
    }
    pub fn ok_html(html: impl Into<Vec<u8>>) -> Self {
        Self {
            status: 200,
            content_type: "text/html; charset=utf-8".into(),
            headers: HashMap::new(),
            body: html.into(),
            stream: None,
        }
    }
    pub fn ok_text(text: impl Into<String>) -> Self {
        Self {
            status: 200,
            content_type: "text/plain; charset=utf-8".into(),
            headers: HashMap::new(),
            body: text.into().into_bytes(),
            stream: None,
        }
    }
    pub fn not_found(msg: impl Into<String>) -> Self {
        let body = json!({ "error": msg.into() });
        Self {
            status: 404,
            content_type: "application/json".into(),
            headers: HashMap::new(),
            body: serde_json::to_vec(&body).unwrap_or_default(),
            stream: None,
        }
    }
    pub fn unauthorized() -> Self {
        Self {
            status: 401,
            content_type: "application/json".into(),
            headers: HashMap::new(),
            body: serde_json::to_vec(&json!({"error":"unauthorized"})).unwrap_or_default(),
            stream: None,
        }
    }
    pub fn forbidden() -> Self {
        Self {
            status: 403,
            content_type: "application/json".into(),
            headers: HashMap::new(),
            body: serde_json::to_vec(&json!({"error":"forbidden — admin role required"}))
                .unwrap_or_default(),
            stream: None,
        }
    }
    pub fn bad_request(msg: impl Into<String>) -> Self {
        let body = json!({ "error": msg.into() });
        Self {
            status: 400,
            content_type: "application/json".into(),
            headers: HashMap::new(),
            body: serde_json::to_vec(&body).unwrap_or_default(),
            stream: None,
        }
    }
    pub fn conflict(msg: impl Into<String>) -> Self {
        let body = json!({ "error": msg.into() });
        Self {
            status: 409,
            content_type: "application/json".into(),
            headers: HashMap::new(),
            body: serde_json::to_vec(&body).unwrap_or_default(),
            stream: None,
        }
    }
    pub fn internal_error(msg: impl Into<String>) -> Self {
        let body = json!({ "error": msg.into() });
        Self {
            status: 500,
            content_type: "application/json".into(),
            headers: HashMap::new(),
            body: serde_json::to_vec(&body).unwrap_or_default(),
            stream: None,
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
    pub users: Arc<UserStore>,
    pub shares: Arc<ShareStore>,
    pub settings: SettingsStore,
    pub login_limiter: Arc<AttemptLimiter>,
    pub login_ip_limiter: Arc<AttemptLimiter>,
}

pub struct ApiServer {
    addr: String,
    registry: Arc<AppRegistry>,
    bus: Arc<MessageBus>,
    users: Arc<UserStore>,
    shares: Arc<ShareStore>,
    settings: SettingsStore,
    login_limiter: Arc<AttemptLimiter>,
    login_ip_limiter: Arc<AttemptLimiter>,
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
        users: Arc<UserStore>,
        shares: Arc<ShareStore>,
    ) -> Self {
        // The registry carries the framework config path; per-user settings
        // live in `<config_dir>/users/<username>.toml`.
        let settings = SettingsStore::from_config_path(registry.config_path());
        Self {
            addr: addr.into(),
            registry,
            bus,
            users,
            shares,
            settings,
            login_limiter: Arc::new(AttemptLimiter::new(
                LOGIN_MAX_ATTEMPTS,
                LOGIN_WINDOW_MS,
            )),
            login_ip_limiter: Arc::new(AttemptLimiter::new(
                LOGIN_IP_MAX_ATTEMPTS,
                LOGIN_IP_WINDOW_MS,
            )),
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
            users,
            shares,
            settings,
            login_limiter,
            login_ip_limiter,
        } = self;
        let state = ApiState {
            registry,
            bus,
            users,
            shares,
            settings,
            login_limiter,
            login_ip_limiter,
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
                    let service = router
                        .into_make_service_with_connect_info::<SocketAddr>();
                    let server = axum::serve(listener, service);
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
        .route("/s/:token", get(share_handler).post(share_handler))
        .nest("/api/auth", public_auth.merge(authenticated_auth))
        .nest("/api/core", admin_ops)
        .nest("/admin", admin_page)
        .nest("/apps", apps_proxy)
        .nest("/api", api_proxy)
        .with_state(state)
        .layer(middleware::from_fn(client_ip_middleware))
}

/// Internal header carrying the derived client IP to downstream apps.
pub const CLIENT_IP_HEADER: &str = "x-bytehive-client-ip";

/// Parse a comma-separated list of trusted reverse-proxy IPs (the
/// `BYTEHIVE_TRUSTED_PROXIES` environment variable). Invalid entries are
/// ignored. Loopback peers are always trusted; non-loopback reverse proxies
/// must be listed here for forwarding headers to be honored.
fn parse_trusted_proxy_list(raw: &str) -> Vec<IpAddr> {
    raw.split(',')
        .filter_map(|part| part.trim().parse::<IpAddr>().ok())
        .collect()
}

fn trusted_proxies_from_env() -> Vec<IpAddr> {
    match std::env::var("BYTEHIVE_TRUSTED_PROXIES") {
        Ok(raw) => parse_trusted_proxy_list(&raw),
        Err(_) => Vec::new(),
    }
}

fn is_trusted_proxy_with(ip: IpAddr, extra: &[IpAddr]) -> bool {
    ip.is_loopback() || extra.contains(&ip)
}

fn is_trusted_proxy(ip: IpAddr) -> bool {
    if ip.is_loopback() {
        return true;
    }
    is_trusted_proxy_with(ip, &trusted_proxies_from_env())
}

/// Derive the client IP from forwarding headers of a trusted proxy.
///
/// X-Forwarded-For is walked right-to-left skipping trusted proxy entries and
/// invalid values; the first valid non-proxy IP wins. X-Real-IP is a fallback
/// when XFF yields nothing. All values are parsed through `IpAddr::from_str`
/// and returned in canonical form.
fn forwarded_client_ip(headers: &HeaderMap) -> Option<String> {
    let mut xff_tokens: Vec<&str> = Vec::new();
    for value in headers.get_all("x-forwarded-for").iter() {
        if let Ok(raw) = value.to_str() {
            xff_tokens.extend(
                raw.split(',')
                    .map(str::trim)
                    .filter(|part| !part.is_empty()),
            );
        }
    }
    for token in xff_tokens.into_iter().rev() {
        if let Ok(ip) = token.parse::<IpAddr>() {
            if !is_trusted_proxy(ip) {
                return Some(ip.to_string());
            }
        }
    }
    for value in headers.get_all("x-real-ip").iter() {
        if let Ok(raw) = value.to_str() {
            if let Ok(ip) = raw.trim().parse::<IpAddr>() {
                return Some(ip.to_string());
            }
        }
    }
    None
}

fn resolve_client_ip(req: &Request) -> String {
    let Some(ConnectInfo(addr)) = req.extensions().get::<ConnectInfo<SocketAddr>>() else {
        // No peer information (e.g. tower::oneshot tests): never trust
        // client-supplied forwarding headers.
        return "unknown".to_string();
    };
    let peer = addr.ip();
    if is_trusted_proxy(peer) {
        forwarded_client_ip(req.headers()).unwrap_or_else(|| peer.to_string())
    } else {
        peer.to_string()
    }
}

fn client_ip_from_headers(headers: &HeaderMap) -> String {
    headers
        .get(CLIENT_IP_HEADER)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| raw.trim().parse::<IpAddr>().ok())
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "unknown".to_string())
}

async fn client_ip_middleware(mut req: Request, next: Next) -> Response {
    let ip = resolve_client_ip(&req);
    let name = axum::http::HeaderName::from_static(CLIENT_IP_HEADER);
    match axum::http::HeaderValue::from_str(&ip) {
        Ok(value) => {
            // Overwrite any client-supplied internal header.
            req.headers_mut().insert(name, value);
        }
        Err(_) => {
            req.headers_mut().remove(name);
        }
    }
    next.run(req).await
}

/// True when the original request was HTTPS according to a reverse proxy's
/// `X-Forwarded-Proto` (first value) or RFC 7239 `Forwarded: ...;proto=https`.
pub fn request_is_https(headers: &HeaderMap) -> bool {
    if let Some(value) = headers.get("x-forwarded-proto").and_then(|v| v.to_str().ok()) {
        if let Some(first) = value.split(',').next() {
            if first.trim().eq_ignore_ascii_case("https") {
                return true;
            }
        }
    }
    for value in headers.get_all("forwarded").iter() {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        for part in raw.split([',', ';']) {
            let Some((key, val)) = part.trim().split_once('=') else {
                continue;
            };
            if key.trim().eq_ignore_ascii_case("proto")
                && val
                    .trim()
                    .trim_matches('"')
                    .eq_ignore_ascii_case("https")
            {
                return true;
            }
        }
    }
    false
}

fn session_cookie_header(token: &str, max_age: u64, secure: bool) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!(
        "cc_session={token}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}"
    )
}

fn clear_session_cookie_header(secure: bool) -> String {
    let secure = if secure { "; Secure" } else { "" };
    format!("cc_session=; Path=/; HttpOnly; Max-Age=0{secure}")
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
        .and_then(|v| v.strip_prefix("Bearer ").map(|t| t.trim().to_string()));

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

const MAX_LOGIN_USERNAME_BYTES: usize = 128;

fn valid_login_username(username: &str) -> bool {
    let trimmed = username.trim();
    !trimmed.is_empty()
        && username.len() <= MAX_LOGIN_USERNAME_BYTES
        && !username.chars().any(|c| c.is_control())
}

fn too_many_login_response(retry_after: u64) -> Response {
    (
        StatusCode::TOO_MANY_REQUESTS,
        [(
            axum::http::header::RETRY_AFTER,
            retry_after.to_string(),
        )],
        Json(json!({
            "ok": false,
            "error": "too many login attempts",
            "retry_after": retry_after,
        })),
    )
        .into_response()
}

/// Map a [`UserStore`] error string to an HTTP response: persistence failures
/// are 500, while validation/not-found/conflict errors keep the caller's 4xx
/// status.
fn user_store_error_response(error: String, fallback: StatusCode) -> Response {
    if crate::users::is_persist_error(&error) {
        log::error!("user store persistence failed: {error}");
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({"error": error})),
        )
            .into_response();
    }
    (fallback, Json(json!({"error": error}))).into_response()
}

async fn login_handler(
    State(s): State<ApiState>,
    headers: HeaderMap,
    Json(body): Json<LoginBody>,
) -> Response {
    // Validate usernames before recording any limiter entry or running Argon2.
    if !valid_login_username(&body.username) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok":false,"error":"invalid username or password"})),
        )
            .into_response();
    }

    let attempted_username = body.username.clone();
    let client_ip = client_ip_from_headers(&headers);
    let normalized_username = body.username.trim().to_ascii_lowercase();
    let attempt_key = format!("{client_ip}|{normalized_username}");

    // Per-IP aggregate ceiling first so rotating usernames cannot create
    // unbounded per-account keys or consume unbounded hashing CPU.
    if let Err(retry_after) = s.login_ip_limiter.check_and_record(&client_ip) {
        audit::warn(
            &s.bus,
            "auth.login_failed",
            &attempted_username,
            json!({
                "username": &attempted_username,
                "reason": "rate_limited_ip",
                "client_ip": &client_ip,
            }),
        );
        return too_many_login_response(retry_after);
    }

    if let Err(retry_after) = s.login_limiter.check_and_record(&attempt_key) {
        audit::warn(
            &s.bus,
            "auth.login_failed",
            &attempted_username,
            json!({
                "username": &attempted_username,
                "reason": "rate_limited",
                "client_ip": &client_ip,
            }),
        );
        return too_many_login_response(retry_after);
    }

    let users = Arc::clone(&s.users);
    let username = body.username.clone();
    let password = body.password.clone();
    let result = tokio::task::spawn_blocking(move || users.login(&username, &password))
        .await
        .unwrap_or_else(|e| {
            log::error!("login task panicked: {e}");
            None
        });

    match result {
        Some(sess) => {
            // Clear only the per-account key; the IP aggregate remains in its
            // window so intermittent successful logins cannot reset the
            // per-IP abuse budget.
            s.login_limiter.clear(&attempt_key);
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
            let cookie = session_cookie_header(
                &sess.token,
                sess.cookie_max_age_secs(),
                request_is_https(&headers),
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
            clear_session_cookie_header(request_is_https(&headers)),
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

async fn setup_api_handler(
    State(s): State<ApiState>,
    headers: HeaderMap,
    Json(body): Json<SetupBody>,
) -> Response {
    if !s.users.needs_setup() {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"ok":false,"error":"setup has already been completed"})),
        )
            .into_response();
    }

    let users = Arc::clone(&s.users);
    let password = body.password;
    let setup_password = password.clone();
    let setup_result = tokio::task::spawn_blocking(move || users.complete_setup(&setup_password))
        .await
        .unwrap_or_else(|e| {
            log::error!("setup task panicked: {e}");
            Err("setup task panicked".to_string())
        });
    if let Err(e) = setup_result {
        if crate::users::is_persist_error(&e) {
            log::error!("setup persistence failed: {e}");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"ok": false, "error": e})),
            )
                .into_response();
        }
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"ok": false, "error": e})),
        )
            .into_response();
    }

    audit::info(
        &s.bus,
        "auth.setup_completed",
        "admin",
        json!({ "username": "admin" }),
    );

    let users = Arc::clone(&s.users);
    let login_result = tokio::task::spawn_blocking(move || users.login("admin", &password))
        .await
        .unwrap_or_else(|e| {
            log::error!("setup auto-login task panicked: {e}");
            None
        });

    match login_result {
        Some(sess) => {
            let groups = s.users.groups_for_user(&sess.username);
            let cookie = session_cookie_header(
                &sess.token,
                sess.cookie_max_age_secs(),
                request_is_https(&headers),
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
                "log_level": f.log_level,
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
    log_level: String,
}

async fn framework_config_put_handler(
    State(s): State<ApiState>,
    Extension(ctx): Extension<AuthContext>,
    Json(b): Json<UpdateFrameworkConfigBody>,
) -> Response {
    let section = FrameworkSection {
        http_addr: b.http_addr,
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

    let reg = Arc::clone(&s.registry);
    let result = tokio::task::spawn_blocking(move || {
        reg.update_framework_config(&section).map(|()| section)
    })
    .await;

    match result {
        Ok(Ok(section)) => {
            audit::info(
                &s.bus,
                "core.framework.config_updated",
                &ctx.username,
                json!({
                    "http_addr": section.http_addr,
                    "log_level": section.log_level,
                }),
            );
            Json(json!({
                "ok": true,
                "message": "Saved. Restart the server to apply."
            }))
            .into_response()
        }
        Ok(Err(e)) => {
            (StatusCode::BAD_REQUEST, Json(json!({"error": e.to_string()}))).into_response()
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

const SSE_BRIDGE_POLL_MS: u64 = 100;

/// Bridge a crossbeam bus receiver into a tokio unbounded channel until the
/// tokio receiver is dropped or the bus disconnects. Polling with a timeout
/// lets the thread notice a closed SSE client even when no bus messages
/// arrive; dropping `bus_rx` on exit releases its bus subscription token and
/// `bus.gc()` prunes the dead subscriber immediately.
fn bridge_bus_to_tokio<T, F>(
    bus: Arc<MessageBus>,
    bus_rx: BusReceiver,
    tx: tokio::sync::mpsc::UnboundedSender<T>,
    mut convert: F,
) where
    T: Send + 'static,
    F: FnMut(Arc<BusMessage>) -> Option<T>,
{
    loop {
        if tx.is_closed() {
            break;
        }
        match bus_rx.recv_timeout(std::time::Duration::from_millis(SSE_BRIDGE_POLL_MS)) {
            Ok(msg) => {
                if tx.is_closed() {
                    break;
                }
                if let Some(item) = convert(msg) {
                    if tx.send(item).is_err() {
                        break;
                    }
                }
            }
            Err(crossbeam_channel::RecvTimeoutError::Timeout) => continue,
            Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
        }
    }
    // Explicitly drop before returning so the subscription token is released
    // even if the loop exits through any branch, then remove the dead entry.
    drop(bus_rx);
    bus.gc();
}

fn spawn_sse_bridge<T, F>(
    bus: Arc<MessageBus>,
    name: &str,
    bus_rx: BusReceiver,
    tx: tokio::sync::mpsc::UnboundedSender<T>,
    convert: F,
) -> std::io::Result<std::thread::JoinHandle<()>>
where
    T: Send + 'static,
    F: FnMut(Arc<BusMessage>) -> Option<T> + Send + 'static,
{
    std::thread::Builder::new()
        .name(name.to_string())
        .spawn(move || bridge_bus_to_tokio(bus, bus_rx, tx, convert))
}

async fn events_handler(
    State(s): State<ApiState>,
) -> Sse<impl futures_util::Stream<Item = Result<Event, Infallible>>> {
    let rx = s.bus.sub("*");
    let (tx, rx_tok) = tokio::sync::mpsc::unbounded_channel::<Arc<BusMessage>>();
    let _ = spawn_sse_bridge(
        Arc::clone(&s.bus),
        "sse-bridge",
        rx,
        tx,
        |msg| Some(msg),
    );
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
    let _ = spawn_sse_bridge(
        Arc::clone(&s.bus),
        "user-sse-bridge",
        rx,
        tx,
        move |msg: Arc<BusMessage>| {
            let payload =
                crate::user_events::visible_share_event(&shares, &auth, &msg)?;
            Some((msg, payload))
        },
    );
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
    let username = b.username.clone();
    let display_name = b.display_name.clone();
    let password = b.password;
    let target_groups = if b.groups.is_empty() {
        vec!["user".to_string()]
    } else {
        b.groups
    };
    let users = Arc::clone(&s.users);
    let username_task = username.clone();
    let display_name_task = display_name.clone();
    let groups_task = target_groups.clone();
    let result = tokio::task::spawn_blocking(move || -> Result<(), String> {
        // Hash inside the blocking pool; UserStore::hash_password acquires the
        // process-wide password hashing slot only for the Argon2 call.
        let entry = UserEntry {
            username: username_task.clone(),
            password_hash: UserStore::hash_password(&password),
            display_name: display_name_task,
            id: String::new(),
        };
        users.add_user(entry)?;
        for group in &groups_task {
            if let Err(e) = users.add_member_to_group(group, &username_task) {
                log::warn!("create_user: add to group '{group}': {e}");
            }
        }
        Ok(())
    })
    .await;
    match result {
        Ok(Ok(())) => {}
        Ok(Err(e)) => return user_store_error_response(e, StatusCode::CONFLICT),
        Err(e) => {
            log::error!("create_user task panicked: {e}");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "create user task panicked"})),
            )
                .into_response();
        }
    }

    let groups = s.users.groups_for_user(&username);
    audit::info(
        &s.bus,
        "core.user.created",
        &ctx.username,
        json!({
            "username": &username,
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
    let password_changed = b.password.is_some();
    let users = Arc::clone(&s.users);
    let username_task = username.clone();
    let result = tokio::task::spawn_blocking(move || {
        let display_name_changed = match &b.display_name {
            Some(new_name) => users
                .list_users()
                .into_iter()
                .find(|u| u.username == username_task)
                .map(|u| u.display_name != *new_name)
                .unwrap_or(false),
            None => false,
        };
        // UserStore::update_user hashes the password before taking any locks.
        let res = users.update_user(&username_task, b.display_name, b.password.as_deref());
        (res, display_name_changed)
    })
    .await;
    match result {
        Ok((Ok(()), display_name_changed)) => {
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
        Ok((Err(e), _)) => user_store_error_response(e, StatusCode::NOT_FOUND),
        Err(e) => {
            log::error!("update_user task panicked: {e}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({"error": "update user task panicked"})),
            )
                .into_response()
        }
    }
}

async fn delete_user_handler(
    State(s): State<ApiState>,
    Extension(ctx): Extension<AuthContext>,
    Path(username): Path<String>,
) -> Response {
    let user_id = s.users.user_id_for_username(&username);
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
                json!({ "username": &username, "user_id": user_id }),
            );
            Json(json!({"ok":true})).into_response()
        }
        Err(e) => user_store_error_response(e, StatusCode::NOT_FOUND),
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
        Err(e) => user_store_error_response(e, StatusCode::CONFLICT),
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
        Err(e) => user_store_error_response(e, StatusCode::NOT_FOUND),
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
        Err(e) => user_store_error_response(e, StatusCode::NOT_FOUND),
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
        Err(e) => user_store_error_response(e, StatusCode::NOT_FOUND),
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
        Err(e) => user_store_error_response(e, StatusCode::CONFLICT),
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
        Err(e) => user_store_error_response(e, StatusCode::NOT_FOUND),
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
        out.push_str("[[users]]\n");
        if !u.id.is_empty() {
            out.push_str(&format!("id = {:?}\n", u.id));
        }
        out.push_str(&format!(
            "username = {:?}\npassword_hash = {:?}\ndisplay_name = {:?}\n\n",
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
    let log_path = redact_log_path(&path);
    let query = uri.query().unwrap_or("").to_string();
    let mut headers = HashMap::new();
    for (k, v) in req.headers() {
        if let Ok(v) = v.to_str() {
            headers.insert(k.to_string().to_lowercase(), v.to_string());
        }
    }
    let body = match read_body_limited(req.into_body(), MAX_BODY_BYTES).await {
        Ok(body) => body,
        Err((status, msg)) => {
            log::warn!(
                "dispatch_to_registry body error {} {} status={}",
                method,
                log_path,
                status.as_u16()
            );
            return (status, Json(json!({"error": msg}))).into_response();
        }
    };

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
        log_path,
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
                log_path,
                start.elapsed().as_millis()
            );
            HttpResponse::internal_error("handler panicked")
        }
    };
    let streamed = resp.stream.is_some();
    let content_length = resp
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        .map(|(_, v)| v.clone());
    if streamed {
        if let Some(cl) = content_length.as_deref() {
            log::info!(
                "dispatch_to_registry done {} {} status={} streamed=true content-length={} elapsed_ms={}",
                method,
                log_path,
                resp.status,
                cl,
                start.elapsed().as_millis()
            );
        } else {
            log::info!(
                "dispatch_to_registry done {} {} status={} streamed=true elapsed_ms={}",
                method,
                log_path,
                resp.status,
                start.elapsed().as_millis()
            );
        }
    } else if let Some(cl) = content_length.as_deref() {
        log::info!(
            "dispatch_to_registry done {} {} status={} body_bytes={} streamed=false content-length={} elapsed_ms={}",
            method,
            log_path,
            resp.status,
            resp.body.len(),
            cl,
            start.elapsed().as_millis()
        );
    } else {
        log::info!(
            "dispatch_to_registry done {} {} status={} body_bytes={} streamed=false elapsed_ms={}",
            method,
            log_path,
            resp.status,
            resp.body.len(),
            start.elapsed().as_millis()
        );
    }

    let HttpResponse {
        status,
        content_type,
        headers,
        body,
        stream,
    } = resp;
    let body = match stream {
        Some(stream) => Body::from_stream(stream.into_stream()),
        None => Body::from(body),
    };
    let mut builder = Response::builder()
        .status(status)
        .header("content-type", &content_type);
    for (k, v) in &headers {
        builder = builder.header(k.as_str(), v.as_str());
    }
    match builder.body(body) {
        Ok(response) => response,
        Err(e) => {
            log::error!(
                "dispatch_to_registry response build failed {} {} error={e}",
                method,
                log_path
            );
            fallback_500_response()
        }
    }
}

fn fallback_500_response() -> Response {
    let mut response = Response::new(Body::from(
        serde_json::to_vec(&json!({"error": "internal server error"})).unwrap_or_default(),
    ));
    *response.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
    response.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/json"),
    );
    response
}

const MAX_BODY_BYTES: usize = 512 * 1024 * 1024;
const SHARE_PATH_PREFIX: &str = "/api/filebrowser/s/";

/// Accept at most `limit` body bytes; a length-limit error maps to 413 and any
/// other body error (disconnect/malformed stream) maps to 400.
async fn read_body_limited(
    body: Body,
    limit: usize,
) -> Result<Vec<u8>, (StatusCode, &'static str)> {
    match axum::body::to_bytes(body, limit).await {
        Ok(bytes) => Ok(bytes.to_vec()),
        Err(err) => {
            if is_length_limit_error(&err) {
                Err((StatusCode::PAYLOAD_TOO_LARGE, "request body too large"))
            } else {
                Err((StatusCode::BAD_REQUEST, "failed to read request body"))
            }
        }
    }
}

fn is_length_limit_error(err: &axum::Error) -> bool {
    use std::error::Error as StdError;
    let mut current: Option<&(dyn StdError + 'static)> = Some(err);
    while let Some(e) = current {
        if e.downcast_ref::<http_body_util::LengthLimitError>().is_some() {
            return true;
        }
        current = e.source();
    }
    false
}

/// Redact public share tokens from paths written to logs. The route is
/// `/api/filebrowser/s/<token>`; keep only a short prefix of the token.
fn redact_log_path(path: &str) -> String {
    let Some(rest) = path.strip_prefix(SHARE_PATH_PREFIX) else {
        return path.to_string();
    };
    if rest.is_empty() {
        return path.to_string();
    }
    let (token, suffix) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    if token.is_empty() {
        return path.to_string();
    }
    let shown: String = token.chars().take(8).collect();
    format!("{SHARE_PATH_PREFIX}{shown}\u{2026}{suffix}")
}

pub fn parse_cookie<'a>(header: &'a str, name: &str) -> Option<&'a str> {
    if name.is_empty() {
        return None;
    }
    for part in header.split(';') {
        let part = part.trim();
        let Some(rest) = part.strip_prefix(name) else {
            continue;
        };
        let Some(val) = rest.strip_prefix('=') else {
            continue;
        };
        let val = val.trim();
        if !val.is_empty() {
            return Some(val);
        }
    }
    None
}

pub fn urlencoded(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

/// Percent-decode UTF-8 bytes. Malformed escapes are kept verbatim and `+`
/// is left as a literal plus (path/segment semantics, not form encoding).
pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
#[path = "../tests/unit/unit_test_http_export.rs"]
mod export_tests;

#[cfg(test)]
#[path = "../tests/unit/unit_test_http_router.rs"]
mod router_tests;
