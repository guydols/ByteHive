use crate::client::Client;
use crate::exclusions::{ExclusionConfig, Exclusions};
use crate::known_hosts::{ClientStatus, KnownClients};
use crate::server::Server;
use crate::sync_engine::{SyncEngine, SyncEngineConfig};
use crate::{cert_fingerprint, timestamp_id};

use bytehive_core::{
    App, AppContext, AppManifest, BusMessage, CoreError, HttpRequest, HttpResponse, MessageBus,
};
use parking_lot::{Mutex, RwLock};
use rustls::crypto::ring::cipher_suite::{
    TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256,
};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use serde::Deserialize;
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

const METRICS_INTERVAL_SECS: u64 = 60;

#[derive(Debug, Clone, Deserialize)]
pub struct FileSyncConfig {
    pub root: PathBuf,
    pub mode: String,
    pub bind_addr: Option<String>,
    pub server_addr: Option<String>,

    #[serde(default)]
    pub auth_token: Option<String>,

    #[serde(default)]
    pub exclude_patterns: Vec<String>,

    #[serde(default)]
    pub exclude_regex: Vec<String>,

    #[serde(default)]
    pub trash_expiry_days: Option<u64>,

    #[serde(default)]
    pub full_scan_interval_secs: Option<u64>,
}

impl FileSyncConfig {
    pub fn exclusions(&self) -> Arc<Exclusions> {
        Arc::new(Exclusions::compile(&ExclusionConfig {
            exclude_patterns: self.exclude_patterns.clone(),
            exclude_regex: self.exclude_regex.clone(),
        }))
    }
}

enum ShutdownHandle {
    Server(Arc<Server>),
    Client(Arc<Client>),
}

struct State {
    engine: Arc<SyncEngine>,
    cfg: FileSyncConfig,
    shutdown: ShutdownHandle,
    /// Only `Some` in server mode.
    known_clients: Option<Arc<Mutex<KnownClients>>>,
    bus: Arc<MessageBus>,
    #[allow(dead_code)]
    filesync_dir: PathBuf,
}

pub struct FileSyncApp {
    state: RwLock<Option<Arc<State>>>,
}

impl FileSyncApp {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: RwLock::new(None),
        })
    }
}

impl App for FileSyncApp {
    fn manifest(&self) -> AppManifest {
        AppManifest {
            name: "filesync",
            version: env!("CARGO_PKG_VERSION"),
            description: "Bidirectional file-system sync over TLS 1.3 with LZ4 compression.",
            http_prefix: Some("/api/filesync"),
            ui_prefix: Some("/apps/filesync"),
            nav_label: "Filesync",
            nav_icon: "\u{1F5C2}",
            show_in_nav: false,
            subscriptions: &["core.user_deleted"],
            publishes: &[
                "filesync.file_changed",
                "filesync.file_deleted",
                "filesync.sync_complete",
                "filesync.sync_stats",
                "filesync.incremental_stats",
                "filesync.root_stats",
                "filesync.client_joined",
                "filesync.client_approval_needed",
                "filesync.client_approved",
                "filesync.client_rejected",
            ],
        }
    }

    fn start(&self, ctx: AppContext) -> Result<(), CoreError> {
        let cfg: FileSyncConfig = ctx
            .config
            .get()
            .map_err(|e| CoreError::Config(format!("filesync config: {e}")))?;

        let filesync_dir = ctx.config_dir().join("filesync");
        std::fs::create_dir_all(&filesync_dir).map_err(|e| {
            CoreError::Io(std::io::Error::new(
                std::io::ErrorKind::Other,
                format!("filesync: cannot create state dir {filesync_dir:?}: {e}"),
            ))
        })?;

        let node_id = if cfg.mode == "server" {
            format!("srv-{:x}", timestamp_id())
        } else {
            format!("cli-{:x}", timestamp_id())
        };

        let exclusions = cfg.exclusions();
        log::info!(
            "filesync: {} exclusion rule(s) active",
            exclusions.rule_count()
        );

        let engine = Arc::new(SyncEngine::new_configured(
            cfg.root.clone(),
            node_id,
            exclusions,
            SyncEngineConfig {
                trash_expiry_days: cfg.trash_expiry_days,
                full_scan_interval_secs: cfg.full_scan_interval_secs,
            },
        ));

        {
            let eng = Arc::clone(&engine);
            thread::Builder::new()
                .name("filesync-initial-scan".into())
                .spawn(move || match eng.scan() {
                    Ok(m) => {
                        let (fc, dc, tb) = crate::client::count_manifest(&m);
                        log::info!(
                            "filesync: initial scan complete — {fc} file(s), {dc} dir(s), {tb} byte(s)"
                        );
                    }
                    Err(e) => {
                        log::warn!("filesync: initial scan failed (metrics will show 0 until next scan): {e}");
                    }
                })
                .map_err(CoreError::Io)?;
        }

        if cfg.trash_expiry_days.map(|d| d > 0).unwrap_or(false) {
            let eng = Arc::clone(&engine);
            thread::Builder::new()
                .name("filesync-trash-gc".into())
                .spawn(move || loop {
                    thread::sleep(Duration::from_secs(3600));
                    eng.purge_expired_trash();
                })
                .map_err(CoreError::Io)?;
        }

        match cfg.mode.as_str() {
            "server" => {
                let bind = cfg.bind_addr.clone().ok_or_else(|| {
                    CoreError::Config("filesync: bind_addr required for server mode".into())
                })?;

                let bus = Arc::clone(&ctx.bus);
                let eng = Arc::clone(&engine);

                let known_clients = Arc::new(Mutex::new(KnownClients::load_from_config(
                    ctx.config_path.clone(),
                )));

                let tls_server_config = build_server_tls_config(&filesync_dir)
                    .map_err(|e| CoreError::Config(format!("filesync: TLS setup failed: {e}")))?;

                let server = Arc::new(Server::new(
                    eng,
                    bind,
                    Arc::clone(&bus),
                    Arc::clone(&known_clients),
                    tls_server_config,
                ));

                let srv = Arc::clone(&server);
                thread::Builder::new()
                    .name("filesync-server".into())
                    .spawn(move || {
                        if let Err(e) = srv.run() {
                            log::error!("filesync server error: {e}");
                        }
                    })
                    .map_err(CoreError::Io)?;

                spawn_metrics_thread(Arc::clone(&engine), Arc::clone(&ctx.bus), cfg.mode.clone());

                *self.state.write() = Some(Arc::new(State {
                    engine,
                    cfg: cfg.clone(),
                    shutdown: ShutdownHandle::Server(server),
                    known_clients: Some(known_clients),
                    bus,
                    filesync_dir,
                }));
            }

            "client" => {
                let server_addr = cfg.server_addr.clone().ok_or_else(|| {
                    CoreError::Config("filesync: server_addr required for client mode".into())
                })?;

                let bus = Arc::clone(&ctx.bus);
                let eng = Arc::clone(&engine);

                let tls_client_config = build_client_tls_config(&filesync_dir)
                    .map_err(|e| CoreError::Config(format!("filesync: TLS setup failed: {e}")))?;

                let client = Arc::new(Client::new_with_engine(
                    eng,
                    server_addr,
                    Arc::clone(&bus),
                    filesync_dir.clone(),
                    tls_client_config,
                ));

                let cli = Arc::clone(&client);
                thread::Builder::new()
                    .name("filesync-client".into())
                    .spawn(move || cli.run())
                    .map_err(CoreError::Io)?;

                spawn_metrics_thread(Arc::clone(&engine), Arc::clone(&ctx.bus), cfg.mode.clone());

                *self.state.write() = Some(Arc::new(State {
                    engine,
                    cfg: cfg.clone(),
                    shutdown: ShutdownHandle::Client(client),
                    known_clients: None,
                    bus,
                    filesync_dir,
                }));
            }

            other => {
                return Err(CoreError::Config(format!(
                    "filesync: unknown mode {other:?} (expected \"server\" or \"client\")"
                )));
            }
        }

        log::info!(
            "filesync started in {} mode (TLS 1.3 mutual auth), root={:?}",
            cfg.mode,
            cfg.root
        );
        Ok(())
    }

    fn stop(&self) {
        log::info!("filesync stopping");
        let state = self.state.write().take();
        if let Some(s) = state {
            match &s.shutdown {
                ShutdownHandle::Server(srv) => srv.shutdown(),
                ShutdownHandle::Client(cli) => cli.shutdown(),
            }
        }
    }

    fn handle_http(&self, req: &HttpRequest) -> Option<HttpResponse> {
        let guard = self.state.read();
        let state = guard.as_ref()?;

        let sub = req.path.strip_prefix("/api/filesync").unwrap_or(&req.path);

        // Admin-only surface, gated on the authenticated context (not on the
        // route) so that no mutating method on this subtree is reachable by a
        // non-admin user:
        //   * all of /known-clients (listing, approve/reject, label, delete);
        //   * every non-read-only method (anything other than GET/HEAD), which
        //     covers rescan, trash restore/purge/empty, and any future mutating
        //     route. This also applies to the unmatched fallthrough, so an
        //     unknown POST/DELETE cannot be used to probe or mutate as non-admin.
        // Read-only GETs for status, manifest and trash listing stay open to any
        // authenticated user.
        if is_known_clients_path(sub) || !is_read_only_method(&req.method) {
            if let Some(resp) = admin_gate(req) {
                return Some(resp);
            }
        }

        match (req.method.as_str(), sub) {
            ("GET", "" | "/" | "/status") => {
                let manifest = state.engine.get_manifest();
                let (file_count, dir_count, total_bytes) = crate::client::count_manifest(&manifest);
                let pending = state
                    .known_clients
                    .as_ref()
                    .map(|kc| kc.lock().pending_count())
                    .unwrap_or(0);
                Some(HttpResponse::ok_json(json!({
                    "mode":              state.cfg.mode,
                    "root":              state.cfg.root,
                    "node_id":           state.engine.node_id(),
                    "file_count":        file_count,
                    "dir_count":         dir_count,
                    "total_bytes":       total_bytes,
                    "tls":               "TLS 1.3 / ECDSA P-384 (mutual auth)",
                    "pending_approvals": pending,
                    "exclude_patterns":  state.cfg.exclude_patterns,
                    "exclude_regex":     state.cfg.exclude_regex,
                })))
            }

            ("GET", "/manifest") => {
                let manifest = state.engine.get_manifest();
                let files: Vec<_> = manifest
                    .files
                    .values()
                    .map(|m| {
                        json!({
                            "path":        m.rel_path,
                            "size":        m.size,
                            "modified_ms": m.modified_ms,
                            "is_dir":      m.is_dir,
                            "hash":        crate::hex(&m.hash),
                        })
                    })
                    .collect();
                Some(HttpResponse::ok_json(json!({ "files": files })))
            }

            ("POST", "/rescan") => match state.engine.scan() {
                Ok(m) => {
                    let (file_count, dir_count, total_bytes) = crate::client::count_manifest(&m);
                    Some(HttpResponse::ok_json(json!({
                        "ok":          true,
                        "file_count":  file_count,
                        "dir_count":   dir_count,
                        "total_bytes": total_bytes,
                    })))
                }
                Err(e) => Some(HttpResponse::internal_error(e.to_string())),
            },

            ("GET", "/known-clients") => {
                let Some(ref kc_arc) = state.known_clients else {
                    return Some(HttpResponse::ok_json(json!({
                        "clients": [],
                        "mode": state.cfg.mode,
                        "note": "known-clients management is only available in server mode"
                    })));
                };
                let kc = kc_arc.lock();
                let clients: Vec<_> = kc
                    .list()
                    .iter()
                    .map(|c| {
                        json!({
                            "node_id":       c.node_id,
                            "fingerprint":   c.fingerprint,
                            "label":         c.label,
                            "status":        c.status.as_str(),
                            "addr":          c.addr,
                            "first_seen_ms": c.first_seen_ms,
                            "last_seen_ms":  c.last_seen_ms,
                            "bound_user":    c.bound_user,
                        })
                    })
                    .collect();
                Some(HttpResponse::ok_json(json!({ "clients": clients })))
            }

            ("POST", sub) if sub.starts_with("/known-clients/") && sub.ends_with("/approve") => {
                let fp = sub
                    .trim_start_matches("/known-clients/")
                    .trim_end_matches("/approve");
                let Some(ref kc_arc) = state.known_clients else {
                    return Some(HttpResponse::bad_request(
                        "known-clients management is only available in server mode".to_string(),
                    ));
                };
                // Optional body: {"bound_user": "alice"} (empty/null clears,
                // omitted leaves the current value untouched).
                let bound_update = match parse_approve_body(&req.body) {
                    Ok(v) => v,
                    Err(e) => return Some(HttpResponse::bad_request(e)),
                };
                let (node_id, label, bound_user) = {
                    let mut kc = kc_arc.lock();
                    if kc.get(fp).is_none() {
                        return Some(HttpResponse::not_found(format!(
                            "no client with fingerprint {fp}"
                        )));
                    }
                    if let Some(bound) = bound_update {
                        kc.set_bound_user(fp, bound);
                    }
                    if !kc.set_status(fp, ClientStatus::Allowed) {
                        return Some(HttpResponse::not_found(format!(
                            "no client with fingerprint {fp}"
                        )));
                    }
                    let (node_id, label) = client_identity(&kc, fp);
                    let bound_user = kc.get(fp).and_then(|c| c.bound_user.clone());
                    (node_id, label, bound_user)
                };
                state.bus.publish(
                    "filesync",
                    "filesync.client_approved",
                    json!({
                        "fingerprint": fp,
                        "node_id": node_id,
                        "bound_user": bound_user,
                    }),
                );
                log::info!(
                    "filesync: client approved — {} fp={}…",
                    crate::known_hosts::client_ref(&node_id, &label),
                    &fp[..16.min(fp.len())]
                );
                Some(HttpResponse::ok_json(json!({
                    "ok": true,
                    "bound_user": bound_user,
                })))
            }

            ("POST", sub) if sub.starts_with("/known-clients/") && sub.ends_with("/reject") => {
                let fp = sub
                    .trim_start_matches("/known-clients/")
                    .trim_end_matches("/reject");
                let Some(ref kc_arc) = state.known_clients else {
                    return Some(HttpResponse::bad_request(
                        "known-clients management is only available in server mode".to_string(),
                    ));
                };
                let (node_id, label) = {
                    let mut kc = kc_arc.lock();
                    if !kc.set_status(fp, ClientStatus::Rejected) {
                        return Some(HttpResponse::not_found(format!(
                            "no client with fingerprint {fp}"
                        )));
                    }
                    client_identity(&kc, fp)
                };
                state.bus.publish(
                    "filesync",
                    "filesync.client_rejected",
                    json!({ "fingerprint": fp, "node_id": node_id }),
                );
                log::info!(
                    "filesync: client rejected — {} fp={}…",
                    crate::known_hosts::client_ref(&node_id, &label),
                    &fp[..16.min(fp.len())]
                );
                Some(HttpResponse::ok_json(json!({ "ok": true })))
            }

            ("POST", sub) if sub.starts_with("/known-clients/") && sub.ends_with("/label") => {
                let fp = sub
                    .trim_start_matches("/known-clients/")
                    .trim_end_matches("/label");
                let Some(ref kc_arc) = state.known_clients else {
                    return Some(HttpResponse::bad_request(
                        "known-clients management is only available in server mode".to_string(),
                    ));
                };
                // A missing or malformed body is an error, not an implicit "clear".
                let Some(raw) = req
                    .json()
                    .ok()
                    .and_then(|v: serde_json::Value| v.get("label")?.as_str().map(str::to_owned))
                else {
                    return Some(HttpResponse::bad_request(
                        "body must be JSON with a string \"label\" field".to_string(),
                    ));
                };
                let label = match crate::known_hosts::validate_label(&raw) {
                    Ok(l) => l,
                    Err(e) => return Some(HttpResponse::bad_request(e)),
                };
                let mut kc = kc_arc.lock();
                if !kc.set_label(fp, &label) {
                    return Some(HttpResponse::not_found(format!(
                        "no client with fingerprint {fp}"
                    )));
                }
                let node_id = kc.get(fp).map(|c| c.node_id.clone()).unwrap_or_default();
                drop(kc);
                log::info!(
                    "filesync: client label changed — node={node_id} fp={}… label={}",
                    &fp[..16.min(fp.len())],
                    if label.is_empty() {
                        "(cleared)".to_string()
                    } else {
                        format!("\"{label}\"")
                    }
                );
                Some(HttpResponse::ok_json(json!({ "ok": true, "label": label })))
            }

            ("DELETE", sub) if sub.starts_with("/known-clients/") => {
                let fp = sub.trim_start_matches("/known-clients/");
                let Some(ref kc_arc) = state.known_clients else {
                    return Some(HttpResponse::bad_request(
                        "known-clients management is only available in server mode".to_string(),
                    ));
                };
                let mut kc = kc_arc.lock();
                if kc.remove(fp) {
                    log::info!(
                        "filesync: client entry removed — fp={}…",
                        &fp[..16.min(fp.len())]
                    );
                    Some(HttpResponse::ok_json(json!({ "ok": true })))
                } else {
                    Some(HttpResponse::not_found(format!(
                        "no client with fingerprint {fp}"
                    )))
                }
            }

            ("GET", "/trash") => {
                let entries: Vec<_> = state
                    .engine
                    .list_trash()
                    .into_iter()
                    .map(|e| {
                        json!({
                            "id":             e.id,
                            "original_path":  e.original_path,
                            "deleted_at_ms":  e.deleted_at_ms,
                            "size":           e.size,
                            "is_dir":         e.is_dir,
                            "deleted_by":     e.deleted_by,
                        })
                    })
                    .collect();
                Some(HttpResponse::ok_json(json!({ "entries": entries })))
            }

            ("POST", sub) if sub.starts_with("/trash/") && sub.ends_with("/restore") => {
                let id = sub
                    .trim_start_matches("/trash/")
                    .trim_end_matches("/restore");
                let dest: Option<PathBuf> = req
                    .json()
                    .ok()
                    .and_then(|v: serde_json::Value| {
                        v.get("dest")
                            .and_then(|d| d.as_str())
                            .filter(|s| !s.is_empty())
                            .map(PathBuf::from)
                    });
                match state
                    .engine
                    .restore_trash_entry_with_dest(id, dest.as_deref())
                {
                    Ok(restored) => {
                        Some(HttpResponse::ok_json(json!({ "ok": true, "path": restored })))
                    }
                    Err(e) if e.contains("already exists") => {
                        Some(HttpResponse::conflict(e))
                    }
                    Err(e) => Some(HttpResponse::bad_request(e)),
                }
            }

            ("DELETE", sub) if sub.starts_with("/trash/") => {
                let id = sub.trim_start_matches("/trash/");
                match state.engine.purge_trash_entry(id) {
                    Ok(()) => Some(HttpResponse::ok_json(json!({ "ok": true }))),
                    Err(e) => Some(HttpResponse::not_found(e)),
                }
            }

            ("DELETE", "/trash") => {
                let count = state.engine.empty_trash();
                Some(HttpResponse::ok_json(
                    json!({ "ok": true, "purged": count }),
                ))
            }

            ("POST", "/trash/purge-expired") => {
                let count = state.engine.purge_expired_trash();
                Some(HttpResponse::ok_json(
                    json!({ "ok": true, "purged": count }),
                ))
            }

            _ => None,
        }
    }

    fn on_message(&self, msg: &Arc<BusMessage>) {
        if msg.topic != "core.user_deleted" {
            return;
        }
        let Some(username) = msg.payload.get("username").and_then(|v| v.as_str()) else {
            return;
        };
        if username.trim().is_empty() {
            return;
        }
        let state = self.state.read();
        let Some(state) = state.as_ref() else {
            return;
        };
        let Some(ref kc_arc) = state.known_clients else {
            return;
        };
        let cleared = kc_arc.lock().clear_bound_user(username);
        if cleared > 0 {
            log::info!(
                "filesync: cleared bound_user for deleted user '{username}' on {cleared} client(s)"
            );
        }
    }
}

/// Parse the optional approval body.
/// Returns `Ok(None)` when the body is absent/empty or has no `bound_user`
/// field, `Ok(Some(None))` for explicit null/empty clear, and
/// `Ok(Some(Some(user)))` for a validated binding.
fn parse_approve_body(body: &[u8]) -> Result<Option<Option<String>>, String> {
    if body.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(None);
    }
    let value: serde_json::Value = serde_json::from_slice(body)
        .map_err(|_| "body must be JSON (optional {\"bound_user\": ...})".to_string())?;
    let Some(obj) = value.as_object() else {
        return Err("body must be a JSON object".to_string());
    };
    let Some(raw) = obj.get("bound_user") else {
        return Ok(None);
    };
    if raw.is_null() {
        return Ok(Some(None));
    }
    let Some(s) = raw.as_str() else {
        return Err("bound_user must be a string or null".to_string());
    };
    let bound = crate::known_hosts::validate_bound_user(s)?;
    Ok(Some(bound))
}

/// True for `/known-clients` and anything beneath it.
fn is_known_clients_path(sub: &str) -> bool {
    sub == "/known-clients" || sub.starts_with("/known-clients/")
}

/// Methods that cannot change state. Everything else is treated as mutating.
fn is_read_only_method(method: &str) -> bool {
    matches!(method, "GET" | "HEAD")
}

/// Admin check, mirroring `admin_middleware` in bytehive-core's http module:
/// the request must carry an authenticated context whose groups include admin.
/// `None` means the caller may proceed.
fn admin_gate(req: &HttpRequest) -> Option<HttpResponse> {
    match req.auth.as_ref() {
        Some(ctx) if ctx.is_admin() => None,
        Some(_) => Some(HttpResponse::forbidden()),
        None => Some(HttpResponse::unauthorized()),
    }
}

/// `(node_id, label)` for a fingerprint, or empty strings if unknown.
fn client_identity(kc: &KnownClients, fingerprint: &str) -> (String, String) {
    kc.get(fingerprint)
        .map(|c| (c.node_id.clone(), c.label.clone()))
        .unwrap_or_default()
}

fn spawn_metrics_thread(engine: Arc<SyncEngine>, bus: Arc<MessageBus>, mode: String) {
    thread::Builder::new()
        .name("filesync-metrics".into())
        .spawn(move || metrics_loop(engine, bus, mode))
        .expect("spawn filesync-metrics thread");
}

fn metrics_loop(engine: Arc<SyncEngine>, bus: Arc<MessageBus>, mode: String) {
    loop {
        thread::sleep(Duration::from_secs(METRICS_INTERVAL_SECS));

        let manifest = engine.get_manifest();
        let (file_count, dir_count, total_bytes) = crate::client::count_manifest(&manifest);

        bus.publish(
            "filesync",
            "filesync.root_stats",
            json!({
                "node":          manifest.node_id,
                "mode":          mode,
                "file_count":    file_count,
                "dir_count":     dir_count,
                "total_bytes":   total_bytes,
                "total_entries": file_count + dir_count,
                "root":          engine.root(),
            }),
        );
    }
}

fn strong_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::CryptoProvider {
        cipher_suites: vec![TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256],
        ..rustls::crypto::ring::default_provider()
    })
}

fn load_or_generate_identity(
    dir: &Path,
    name: &str,
) -> Result<(CertificateDer<'static>, PrivatePkcs8KeyDer<'static>), String> {
    let cert_path = dir.join(format!("{name}.der"));
    let key_path = dir.join(format!("{name}.key.der"));

    if cert_path.exists() && key_path.exists() {
        let cert_bytes =
            std::fs::read(&cert_path).map_err(|e| format!("cannot read {cert_path:?}: {e}"))?;
        let key_bytes =
            std::fs::read(&key_path).map_err(|e| format!("cannot read {key_path:?}: {e}"))?;

        let fp = cert_fingerprint(&cert_bytes);
        log::debug!(
            "filesync: loaded {name} identity from disk (fp: {}…)",
            &fp[..16]
        );

        Ok((
            CertificateDer::from(cert_bytes),
            PrivatePkcs8KeyDer::from(key_bytes),
        ))
    } else {
        let (cert, key) = generate_self_signed_cert()?;

        if let Err(e) = std::fs::create_dir_all(dir) {
            return Err(format!("cannot create dir {dir:?}: {e}"));
        }
        std::fs::write(&cert_path, cert.as_ref())
            .map_err(|e| format!("cannot write {cert_path:?}: {e}"))?;
        std::fs::write(&key_path, key.secret_pkcs8_der())
            .map_err(|e| format!("cannot write {key_path:?}: {e}"))?;

        let fp = cert_fingerprint(cert.as_ref());
        log::info!(
            "filesync: generated new {name} identity certificate \
             (fp: {}…) at {cert_path:?}",
            &fp[..16]
        );

        Ok((cert, key))
    }
}

fn generate_self_signed_cert(
) -> Result<(CertificateDer<'static>, PrivatePkcs8KeyDer<'static>), String> {
    use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P384_SHA384};

    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)
        .map_err(|e| format!("key generation failed: {e}"))?;

    let params = CertificateParams::new(vec!["filesync.local".to_string()])
        .map_err(|e| format!("cert params failed: {e}"))?;

    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| format!("self-sign failed: {e}"))?;

    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key_der = PrivatePkcs8KeyDer::from(key_pair.serialize_der());

    Ok((cert_der, key_der))
}

pub fn build_server_tls_config(filesync_dir: &Path) -> Result<Arc<rustls::ServerConfig>, String> {
    let (cert, key) = load_or_generate_identity(filesync_dir, "server")?;

    let config = rustls::ServerConfig::builder_with_provider(strong_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("protocol version config failed: {e}"))?
        .with_client_cert_verifier(Arc::new(AcceptAnyClientCert))
        .with_single_cert(vec![cert], key.into())
        .map_err(|e| format!("certificate config failed: {e}"))?;

    Ok(Arc::new(config))
}

pub fn build_ephemeral_client_tls_config() -> Arc<rustls::ClientConfig> {
    let (cert, key) = generate_self_signed_cert().expect("ephemeral cert generation failed");
    rustls::ClientConfig::builder_with_provider(strong_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3 must be available")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
        .with_client_auth_cert(vec![cert], key.into())
        .expect("ephemeral client cert config failed")
        .into()
}

pub fn build_client_tls_config(filesync_dir: &Path) -> Result<Arc<rustls::ClientConfig>, String> {
    let (cert, key) = load_or_generate_identity(filesync_dir, "client")?;

    let config = rustls::ClientConfig::builder_with_provider(strong_crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("protocol version config failed: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCert))
        .with_client_auth_cert(vec![cert], key.into())
        .map_err(|e| format!("client certificate config failed: {e}"))?;

    Ok(Arc::new(config))
}

#[derive(Debug)]
struct AcceptAnyCert;

impl rustls::client::danger::ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug)]
struct AcceptAnyClientCert;

impl rustls::server::danger::ClientCertVerifier for AcceptAnyClientCert {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        Ok(rustls::server::danger::ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        // TLS 1.3 only — reject any TLS 1.2 attempt.
        Err(rustls::Error::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
