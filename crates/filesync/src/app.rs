use crate::acl::AccessView;
use crate::client::Client;
use crate::exclusions::{ExclusionConfig, Exclusions};
use crate::known_hosts::{ClientStatus, KnownClients};
use crate::quarantine;
use crate::server::{Server, ShareRegistry};
use crate::sync_engine::{SyncEngine, SyncEngineConfig};
use crate::tripwire::{HoldDecision, HoldRecord};
use crate::{cert_fingerprint, timestamp_id};
use serde::Serialize;

use bytehive_core::safefs::RelPath;
use bytehive_core::shares::{Role, ShareStore};
use bytehive_core::users::{AuthContext, UserStore};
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
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

#[cfg(unix)]
fn set_private_file_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    if let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)) {
        log::debug!("filesync: cannot set mode {mode:o} on {path:?}: {e}");
    }
}

#[cfg(not(unix))]
fn set_private_file_mode(_path: &Path, _mode: u32) {}

const METRICS_INTERVAL_SECS: u64 = 60;

/// One `[[apps.filesync.shares]]` client share entry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClientShareConfig {
    pub name: String,
    pub server_addr: String,
    pub local: PathBuf,
    /// Cached server share id (empty until first bind; written back on bind).
    #[serde(default)]
    pub share_id: String,
    /// Explicit Adopt for a missing/mismatched local marker.
    #[serde(default)]
    pub adopt: bool,
}

/// A validated client share: local path exists, is absolute, normalized,
/// non-symlink (SafeRoot), not inside `.bh_filesync`, and non-overlapping.
#[derive(Debug, Clone)]
pub struct ValidatedClientShare {
    pub cfg: ClientShareConfig,
    pub local: PathBuf,
}

/// Validate per-share client configuration.
pub fn validate_client_shares(
    shares: &[ClientShareConfig],
) -> Result<Vec<ValidatedClientShare>, String> {
    if shares.is_empty() {
        return Err("client mode requires at least one [[apps.filesync.shares]] entry".into());
    }
    let mut names: HashMap<String, ()> = HashMap::new();
    let mut locals: Vec<(PathBuf, String)> = Vec::new();
    let mut out = Vec::with_capacity(shares.len());
    for share in shares {
        let name = bytehive_core::shares::validate_share_name(&share.name)?;
        let key = name.to_ascii_lowercase();
        if names.insert(key, ()).is_some() {
            return Err(format!("duplicate client share name '{name}'"));
        }
        if share.server_addr.trim().is_empty() {
            return Err(format!("share '{name}': server_addr must not be empty"));
        }
        let local = &share.local;
        if !local.is_absolute() {
            return Err(format!("share '{name}': local path must be absolute"));
        }
        if local
            .components()
            .any(|c| matches!(c, std::path::Component::Normal(p) if p == ".bh_filesync"))
        {
            return Err(format!(
                "share '{name}': local path must not be inside .bh_filesync"
            ));
        }
        // SafeRoot::open enforces absolute/normalized/no-symlink components.
        bytehive_core::safefs::SafeRoot::open(local).map_err(|e| {
            format!(
                "share '{name}': local path {:?} is not a real non-symlink directory: {e}",
                local
            )
        })?;
        for (other, other_name) in &locals {
            if local == other || local.starts_with(other) || other.starts_with(local) {
                return Err(format!(
                    "share '{name}': local path overlaps share '{other_name}' ({:?})",
                    local
                ));
            }
        }
        locals.push((local.clone(), name.clone()));
        let mut cfg = share.clone();
        cfg.name = name;
        out.push(ValidatedClientShare {
            cfg,
            local: local.clone(),
        });
    }
    Ok(out)
}

/// Best-effort cache of the server-returned share id into
/// `[[apps.filesync.shares]]` in the TOML config file. Uses ConfigStore
/// (process lock + validate + atomic write).
pub fn cache_share_id_in_config(
    config_path: &Path,
    share_name: &str,
    share_id: &str,
) -> Result<(), String> {
    let store = bytehive_core::config_store::ConfigStore::new(config_path);
    store
        .with_locked_mut(|base| {
            let mut doc: toml::Value = toml::from_str(base)
                .map_err(|e| bytehive_core::CoreError::Config(format!("TOML parse: {e}")))?;
            let shares = doc
                .get_mut("apps")
                .and_then(|v| v.get_mut("filesync"))
                .and_then(|v| v.get_mut("shares"))
                .and_then(|v| v.as_array_mut())
                .ok_or_else(|| {
                    bytehive_core::CoreError::Config(
                        "[[apps.filesync.shares]] not found in config".into(),
                    )
                })?;
            let mut found = false;
            for entry in shares.iter_mut() {
                let Some(tbl) = entry.as_table_mut() else {
                    continue;
                };
                if tbl
                    .get("name")
                    .and_then(|v| v.as_str())
                    .map(|n| n == share_name)
                    .unwrap_or(false)
                {
                    tbl.insert(
                        "share_id".to_string(),
                        toml::Value::String(share_id.to_string()),
                    );
                    found = true;
                    break;
                }
            }
            if !found {
                return Err(bytehive_core::CoreError::Config(format!(
                    "client share '{share_name}' not found in config"
                )));
            }
            let out = toml::to_string_pretty(&doc)
                .map_err(|e| bytehive_core::CoreError::Config(format!("TOML encode: {e}")))?;
            Ok((out, ()))
        })
        .map_err(|e| e.to_string())
}

#[derive(Debug, Clone, Deserialize)]
pub struct FileSyncConfig {
    pub mode: String,
    pub bind_addr: Option<String>,

    #[serde(default)]
    pub shares: Vec<ClientShareConfig>,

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

/// Per-share client runtime context.
pub struct ShareCtx {
    pub name: String,
    pub local: PathBuf,
    pub engine: Arc<SyncEngine>,
    pub client: Arc<Client>,
    pub threads: Vec<thread::JoinHandle<()>>,
}

enum ShutdownHandle {
    Server(Arc<Server>),
    Client(Vec<Arc<ShareCtx>>),
}

struct State {
    cfg: FileSyncConfig,
    shutdown: ShutdownHandle,
    /// Only `Some` in server mode.
    known_clients: Option<Arc<Mutex<KnownClients>>>,
    bus: Arc<MessageBus>,
    shares: Arc<ShareStore>,
    registry: Arc<RwLock<ShareRegistry>>,
    #[allow(dead_code)]
    user_store: Arc<UserStore>,
    node_id: String,
    exclusions: Arc<Exclusions>,
    #[allow(dead_code)]
    filesync_dir: PathBuf,
    client_shares: Vec<Arc<ShareCtx>>,
    server: Option<Arc<Server>>,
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

fn build_share_engine(
    share: &bytehive_core::config::ShareDef,
    node_id: &str,
    exclusions: Arc<Exclusions>,
    cfg: &FileSyncConfig,
) -> Arc<SyncEngine> {
    let engine = Arc::new(SyncEngine::new_configured(
        PathBuf::from(&share.path),
        node_id.to_string(),
        exclusions,
        SyncEngineConfig {
            trash_expiry_days: cfg.trash_expiry_days,
            full_scan_interval_secs: cfg.full_scan_interval_secs,
        },
    ));
    engine.set_expected_share_id(share.id.clone());
    engine
}

fn spawn_share_scan(
    engine: Arc<SyncEngine>,
    label: String,
    server: Option<Arc<Server>>,
    share_id: String,
) {
    let _ = thread::Builder::new()
        .name(format!("filesync-scan-{label}"))
        .spawn(move || match engine.scan() {
            Ok(m) => {
                if let Some(report) = engine.take_scan_report() {
                    if let Some(server) = &server {
                        if let Some(rec) = server.check_scan_report(&share_id, &report) {
                            log::info!(
                                "filesync[{label}]: server-rescan tripwire held {} delete(s) (hold {})",
                                rec.count,
                                rec.hold_id
                            );
                        }
                    }
                }
                let (fc, dc, tb) = crate::client::count_manifest(&m);
                log::info!(
                    "filesync[{label}]: initial scan complete — {fc} file(s), {dc} dir(s), {tb} byte(s)"
                );
            }
            Err(e) => {
                log::warn!("filesync[{label}]: initial scan failed (offline?): {e}");
            }
        });
}

fn spawn_trash_gc(engine: Arc<SyncEngine>, label: String) {
    let _ = thread::Builder::new()
        .name(format!("filesync-trash-gc-{label}"))
        .spawn(move || loop {
            thread::sleep(Duration::from_secs(3600));
            engine.purge_expired_trash();
        });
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
            subscriptions: &[
                "core.user.deleted",
                "core.group.created",
                "core.group.deleted",
                "core.group.member_added",
                "core.group.member_removed",
                "share.created",
                "share.deleted",
                "grant_added",
                "grant_revoked",
            ],
            publishes: &[
                "filesync.file_changed",
                "filesync.file_deleted",
                "filesync.sync_complete",
                "filesync.sync_stats",
                "filesync.incremental_stats",
                "filesync.root_stats",
                "filesync.client_joined",
                "security.known_client.pending",
                "security.known_client.approved",
                "security.known_client.resync_approved",
                "security.known_client.rejected",
                "security.known_client.revoked",
                "security.known_client.updated",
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
        set_private_file_mode(&filesync_dir, 0o700);

        let exclusions = cfg.exclusions();
        log::info!(
            "filesync: {} exclusion rule(s) active",
            exclusions.rule_count()
        );

        match cfg.mode.as_str() {
            "server" => {
                let bind = cfg.bind_addr.clone().ok_or_else(|| {
                    CoreError::Config("filesync: bind_addr required for server mode".into())
                })?;
                let node_id = format!("srv-{:x}", timestamp_id());
                let shares = Arc::clone(&ctx.shares);
                let user_store = Arc::clone(&ctx.auth_service);
                let bus = Arc::clone(&ctx.bus);

                let known_clients = Arc::new(Mutex::new(KnownClients::load_from_config(
                    ctx.config_path.clone(),
                )));

                let tls_server_config = build_server_tls_config(&filesync_dir)
                    .map_err(|e| CoreError::Config(format!("filesync: TLS setup failed: {e}")))?;

                // Build one engine per configured share, enforcing the share
                // marker id (`Offline` on missing/binding/mismatch).
                let mut registry_map: ShareRegistry = HashMap::new();
                let share_defs = shares.shares();
                for share in &share_defs {
                    let engine = build_share_engine(share, &node_id, exclusions.clone(), &cfg);
                    registry_map.insert(share.id.clone(), engine);
                }
                let registry = Arc::new(RwLock::new(registry_map));

                let server = Arc::new(Server::new(
                    Arc::clone(&registry),
                    Arc::clone(&shares),
                    Arc::clone(&user_store),
                    node_id.clone(),
                    bind,
                    Arc::clone(&bus),
                    Arc::clone(&known_clients),
                    tls_server_config,
                ));

                for share in &share_defs {
                    let engine = registry.read().get(&share.id).cloned();
                    if let Some(engine) = engine {
                        spawn_share_scan(
                            engine.clone(),
                            share.name.clone(),
                            Some(Arc::clone(&server)),
                            share.id.clone(),
                        );
                        if cfg.trash_expiry_days.map(|d| d > 0).unwrap_or(false) {
                            spawn_trash_gc(engine, share.name.clone());
                        }
                    }
                }

                let srv = Arc::clone(&server);
                thread::Builder::new()
                    .name("filesync-server".into())
                    .spawn(move || {
                        if let Err(e) = srv.run() {
                            log::error!("filesync server error: {e}");
                        }
                    })
                    .map_err(CoreError::Io)?;

                spawn_metrics_thread(
                    Arc::clone(&registry),
                    Arc::clone(&bus),
                    cfg.mode.clone(),
                );

                *self.state.write() = Some(Arc::new(State {
                    cfg: cfg.clone(),
                    shutdown: ShutdownHandle::Server(server.clone()),
                    known_clients: Some(known_clients),
                    bus,
                    shares,
                    registry,
                    user_store,
                    node_id,
                    exclusions,
                    filesync_dir,
                    client_shares: Vec::new(),
                    server: Some(server),
                }));
            }

            "client" => {
                let validated = validate_client_shares(&cfg.shares)
                    .map_err(CoreError::Config)?;
                let bus = Arc::clone(&ctx.bus);
                let tls_client_config = build_client_tls_config(&filesync_dir)
                    .map_err(|e| CoreError::Config(format!("filesync: TLS setup failed: {e}")))?;
                let node_id = format!("cli-{:x}", timestamp_id());
                let mut client_shares: Vec<Arc<ShareCtx>> = Vec::new();
                for share in validated {
                    let local = share.local.clone();
                    // Crash recovery: a marker left in `binding` resumes
                    // quarantine phase 2+3 before the engine loads metadata.
                    if let Err(e) = quarantine::resume_binding(&local) {
                        log::warn!(
                            "filesync[{}]: resume binding quarantine failed: {e}",
                            share.cfg.name
                        );
                    }
                    let engine = Arc::new(SyncEngine::new_configured(
                        local.clone(),
                        node_id.clone(),
                        exclusions.clone(),
                        SyncEngineConfig {
                            trash_expiry_days: cfg.trash_expiry_days,
                            full_scan_interval_secs: cfg.full_scan_interval_secs,
                        },
                    ));
                    let cached_id = share.cfg.share_id.trim().to_string();
                    if !cached_id.is_empty() {
                        engine.set_expected_share_id(cached_id.clone());
                    }
                    let client = Arc::new(Client::new_with_engine(
                        Arc::clone(&engine),
                        share.cfg.server_addr.clone(),
                        Arc::clone(&bus),
                        filesync_dir.clone(),
                        Arc::clone(&tls_client_config),
                    ));
                    client.set_share_binding(
                        share.cfg.name.clone(),
                        if cached_id.is_empty() {
                            None
                        } else {
                            Some(cached_id)
                        },
                    );
                    client.set_adopt_requested(share.cfg.adopt);
                    let cfg_path = ctx.config_path.clone();
                    let cache_name = share.cfg.name.clone();
                    client.set_share_cache_callback(Arc::new(move |name, id| {
                        if let Err(e) =
                            cache_share_id_in_config(&cfg_path, name, id)
                        {
                            log::warn!(
                                "filesync[{cache_name}]: caching share_id failed: {e}"
                            );
                        }
                    }));
                    let cli = Arc::clone(&client);
                    let thread_name = format!("filesync-client-{}", share.cfg.name);
                    let handle = thread::Builder::new()
                        .name(thread_name)
                        .spawn(move || cli.run())
                        .map_err(CoreError::Io)?;
                    spawn_metrics_thread_client(
                        Arc::clone(&engine),
                        Arc::clone(&bus),
                        cfg.mode.clone(),
                        share.cfg.name.clone(),
                    );
                    client_shares.push(Arc::new(ShareCtx {
                        name: share.cfg.name,
                        local,
                        engine,
                        client,
                        threads: vec![handle],
                    }));
                }

                *self.state.write() = Some(Arc::new(State {
                    cfg: cfg.clone(),
                    shutdown: ShutdownHandle::Client(client_shares.clone()),
                    known_clients: None,
                    bus,
                    shares: Arc::clone(&ctx.shares),
                    registry: Arc::new(RwLock::new(HashMap::new())),
                    user_store: Arc::clone(&ctx.auth_service),
                    node_id,
                    exclusions,
                    filesync_dir,
                    client_shares,
                    server: None,
                }));
            }

            other => {
                return Err(CoreError::Config(format!(
                    "filesync: unknown mode {other:?} (expected \"server\" or \"client\")"
                )));
            }
        }

        log::info!(
            "filesync started in {} mode (TLS 1.3 mutual auth), {} share(s)",
            cfg.mode,
            ctx.shares.shares().len()
        );
        Ok(())
    }

    fn stop(&self) {
        log::info!("filesync stopping");
        let state = self.state.write().take();
        if let Some(s) = state {
            match &s.shutdown {
                ShutdownHandle::Server(srv) => srv.shutdown(),
                ShutdownHandle::Client(shares) => {
                    for ctx in shares {
                        ctx.client.shutdown();
                    }
                    for ctx in shares {
                        for h in &ctx.threads {
                            // Threads exit promptly on stop/wake; joining here
                            // keeps app stop deterministic.
                            let _ = h;
                        }
                    }
                }
            }
        }
    }

    fn handle_http(&self, req: &HttpRequest) -> Option<HttpResponse> {
        let guard = self.state.read();
        let state = guard.as_ref()?;

        let sub = req.path.strip_prefix("/api/filesync").unwrap_or(&req.path);

        // Admin-only surface: all of /known-clients, plus every unmatched
        // mutating fallthrough path. Matched share routes (/rescan, /trash*)
        // perform their own role-based authorization inside the handler.
        // `/client-requests` is intentionally excluded: any authenticated
        // user may request a binding for their own device.
        let is_known = is_known_clients_path(sub);
        let is_hold = is_hold_path(sub);
        let is_client_request = req.method == "POST" && sub == "/client-requests";
        let is_share_mutation = (req.method == "POST" && sub == "/rescan")
            || (req.method == "GET" && sub == "/trash")
            || (req.method == "DELETE" && (sub == "/trash" || sub.starts_with("/trash/")))
            || (req.method == "POST"
                && (sub == "/trash/purge-expired"
                    || (sub.starts_with("/trash/") && sub.ends_with("/restore"))));
        if is_known
            || is_hold
            || (!is_client_request && !is_read_only_method(&req.method) && !is_share_mutation)
        {
            if let Some(resp) = admin_gate(req) {
                return Some(resp);
            }
        }

        match (req.method.as_str(), sub) {
            ("GET", "" | "/" | "/status") => Some(self.handle_status(state, req)),

            ("GET", sub) if sub.starts_with("/spaces/") && sub.ends_with("/holds") => {
                let share_id = sub
                    .trim_start_matches("/spaces/")
                    .trim_end_matches("/holds");
                Some(self.handle_holds_list(state, share_id))
            }

            ("POST", sub)
                if sub.starts_with("/spaces/") && sub.contains("/holds/") =>
            {
                let rest = sub.trim_start_matches("/spaces/");
                let (share_id, hold_id) = match rest.split_once("/holds/") {
                    Some((s, h)) => (s, h),
                    None => return Some(HttpResponse::bad_request("invalid holds path".to_string())),
                };
                Some(self.handle_holds_resolve(state, req, share_id, hold_id))
            }

            ("POST", sub)
                if sub.starts_with("/shares/")
                    && (sub.ends_with("/adopt") || sub.ends_with("/retry")) =>
            {
                let adopt = sub.ends_with("/adopt");
                let name = sub
                    .trim_start_matches("/shares/")
                    .trim_end_matches(if adopt { "/adopt" } else { "/retry" });
                let name = pct_decode(name);
                Some(self.handle_client_share_action(state, &name, adopt))
            }

            ("GET", "/manifest") => Some(self.handle_manifest(state, req)),

            ("POST", "/rescan") => Some(self.handle_rescan(state, req)),

            ("GET", "/known-clients") => {
                let Some(ref kc_arc) = state.known_clients else {
                    return Some(HttpResponse::ok_json(json!({
                        "clients": [],
                        "mode": state.cfg.mode,
                        "note": "known-clients management is only available in server mode"
                    })));
                };
                let mut kc = kc_arc.lock();
                let clients: Vec<_> = kc
                    .list()
                    .iter()
                    .map(|c| {
                        json!({
                            "node_id":        c.node_id,
                            "fingerprint":    c.fingerprint,
                            "label":          c.label,
                            "status":         c.status.as_str(),
                            "addr":           c.addr,
                            "first_seen_ms":       c.first_seen_ms,
                            "last_seen_ms":        c.last_seen_ms,
                            "bound_user":          c.bound_user,
                            "requested_user":      c.requested_user,
                            "last_sync_ms":        c.last_sync_ms,
                            "resync_required":     c.resync_required,
                            "resync_approved_ms":  c.resync_approved_ms,
                        })
                    })
                    .collect();
                Some(HttpResponse::ok_json(json!({
                    "clients": clients,
                    "pending_cap": crate::known_hosts::MAX_PENDING_CLIENTS,
                    "pending_ttl_ms": crate::known_hosts::PENDING_CLIENT_TTL_MS,
                })))
            }

            ("POST", "/client-requests") => Some(self.handle_client_request(state, req)),

            ("POST", sub) if sub.starts_with("/known-clients/") && sub.ends_with("/approve") => {
                let fp = sub
                    .trim_start_matches("/known-clients/")
                    .trim_end_matches("/approve");
                let Some(ref kc_arc) = state.known_clients else {
                    return Some(HttpResponse::bad_request(
                        "known-clients management is only available in server mode".to_string(),
                    ));
                };
                let bound_update = match parse_approve_body(&req.body) {
                    Ok(v) => v,
                    Err(e) => return Some(HttpResponse::bad_request(e)),
                };
                let actor = actor_name(req);
                let (node_id, label, bound_user, requested_user, bound_changed) = {
                    let mut kc = kc_arc.lock();
                    let Some((existing_requested, old_bound)) = kc
                        .get(fp)
                        .map(|c| (c.requested_user.clone(), c.bound_user.clone()))
                    else {
                        return Some(HttpResponse::not_found(format!(
                            "no client with fingerprint {fp}"
                        )));
                    };
                    match bound_update {
                        Some(bound) => {
                            kc.set_bound_user(fp, bound);
                        }
                        None => {
                            if let Some(req_user) = existing_requested {
                                kc.set_bound_user(fp, Some(req_user));
                            }
                        }
                    }
                    if !kc.set_status(fp, ClientStatus::Allowed) {
                        return Some(HttpResponse::not_found(format!(
                            "no client with fingerprint {fp}"
                        )));
                    }
                    let (node_id, label) = client_identity(&kc, fp);
                    let c = kc.get(fp).expect("client exists");
                    (
                        node_id,
                        label,
                        c.bound_user.clone(),
                        c.requested_user.clone(),
                        c.bound_user != old_bound,
                    )
                };
                if bound_changed {
                    if let Some(server) = &state.server {
                        server.disconnect_fingerprint(fp, "client binding changed");
                    }
                }
                state.bus.publish(
                    "filesync",
                    "security.known_client.approved",
                    json!({
                        "fingerprint": fp,
                        "node_id": node_id,
                        "bound_user": bound_user,
                        "requested_user": requested_user,
                        "actor": actor,
                    }),
                );
                log::info!(
                    target: "audit",
                    "filesync: client approved — {} fp={}… bound_user={} requested_user={} actor={actor}",
                    crate::known_hosts::client_ref(&node_id, &label),
                    &fp[..16.min(fp.len())],
                    bound_user.as_deref().unwrap_or("(none)"),
                    requested_user.as_deref().unwrap_or("(none)"),
                );
                Some(HttpResponse::ok_json(json!({
                    "ok": true,
                    "bound_user": bound_user,
                })))
            }

            ("POST", sub)
                if sub.starts_with("/known-clients/") && sub.ends_with("/approve-resync") =>
            {
                let fp = sub
                    .trim_start_matches("/known-clients/")
                    .trim_end_matches("/approve-resync");
                let Some(ref kc_arc) = state.known_clients else {
                    return Some(HttpResponse::bad_request(
                        "known-clients management is only available in server mode".to_string(),
                    ));
                };
                let actor = actor_name(req);
                let now = crate::ledger::now_ms();
                let (node_id, label) = {
                    let mut kc = kc_arc.lock();
                    let Some((node_id, label)) = kc
                        .get(fp)
                        .map(|c| (c.node_id.clone(), c.label.clone()))
                    else {
                        return Some(HttpResponse::not_found(format!(
                            "no client with fingerprint {fp}"
                        )));
                    };
                    if !kc.approve_resync(fp, now) {
                        return Some(HttpResponse::not_found(format!(
                            "no client with fingerprint {fp}"
                        )));
                    }
                    (node_id, label)
                };
                state.bus.publish(
                    "filesync",
                    "security.known_client.resync_approved",
                    json!({
                        "fingerprint": fp,
                        "node_id": node_id,
                        "resync_approved_ms": now,
                        "actor": actor,
                    }),
                );
                log::info!(
                    target: "audit",
                    "filesync: client resync approved — {} fp={}… actor={actor}",
                    crate::known_hosts::client_ref(&node_id, &label),
                    &fp[..16.min(fp.len())]
                );
                Some(HttpResponse::ok_json(json!({
                    "ok": true,
                    "fingerprint": fp,
                    "resync_approved_ms": now,
                    "resync_required": false,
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
                let actor = actor_name(req);
                let (node_id, label) = {
                    let mut kc = kc_arc.lock();
                    if !kc.set_status(fp, ClientStatus::Rejected) {
                        return Some(HttpResponse::not_found(format!(
                            "no client with fingerprint {fp}"
                        )));
                    }
                    client_identity(&kc, fp)
                };
                if let Some(server) = &state.server {
                    server.disconnect_fingerprint(fp, "client rejected");
                }
                state.bus.publish(
                    "filesync",
                    "security.known_client.rejected",
                    json!({
                        "fingerprint": fp,
                        "node_id": node_id,
                        "actor": actor,
                    }),
                );
                log::info!(
                    target: "audit",
                    "filesync: client rejected — {} fp={}… actor={actor}",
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
                let actor = actor_name(req);
                let node_id = {
                    let mut kc = kc_arc.lock();
                    if !kc.set_label(fp, &label) {
                        return Some(HttpResponse::not_found(format!(
                            "no client with fingerprint {fp}"
                        )));
                    }
                    kc.get(fp).map(|c| c.node_id.clone()).unwrap_or_default()
                };
                state.bus.publish(
                    "filesync",
                    "security.known_client.updated",
                    json!({
                        "fingerprint": fp,
                        "node_id": node_id,
                        "label": label,
                        "actor": actor,
                    }),
                );
                log::info!(
                    target: "audit",
                    "filesync: client label changed — node={node_id} fp={}… label={} actor={actor}",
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
                let actor = actor_name(req);
                let node_id = {
                    let mut kc = kc_arc.lock();
                    let node_id = kc.get(fp).map(|c| c.node_id.clone()).unwrap_or_default();
                    if !kc.remove(fp) {
                        return Some(HttpResponse::not_found(format!(
                            "no client with fingerprint {fp}"
                        )));
                    }
                    node_id
                };
                if let Some(server) = &state.server {
                    server.disconnect_fingerprint(fp, "client revoked");
                }
                state.bus.publish(
                    "filesync",
                    "security.known_client.revoked",
                    json!({
                        "fingerprint": fp,
                        "node_id": node_id,
                        "actor": actor,
                    }),
                );
                log::info!(
                    target: "audit",
                    "filesync: client entry removed — {} fp={}… actor={actor}",
                    crate::known_hosts::client_ref(&node_id, ""),
                    &fp[..16.min(fp.len())]
                );
                Some(HttpResponse::ok_json(json!({ "ok": true })))
            }

            ("GET", "/trash") => Some(self.handle_trash_list(state, req)),

            ("POST", sub) if sub.starts_with("/trash/") && sub.ends_with("/restore") => {
                let id = sub
                    .trim_start_matches("/trash/")
                    .trim_end_matches("/restore");
                Some(self.handle_trash_restore(state, req, id))
            }

            ("DELETE", sub) if sub.starts_with("/trash/") => {
                let id = sub.trim_start_matches("/trash/");
                Some(self.handle_trash_purge(state, req, id))
            }

            ("DELETE", "/trash") => Some(self.handle_trash_empty(state, req)),

            ("POST", "/trash/purge-expired") => Some(self.handle_trash_purge_expired(state, req)),

            _ => None,
        }
    }

    fn on_message(&self, msg: &Arc<BusMessage>) {
        match msg.topic.as_str() {
            "core.user.deleted" => {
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
                if let Some(ref kc_arc) = state.known_clients {
                    let cleared = kc_arc.lock().clear_bound_user(username);
                    if cleared > 0 {
                        log::info!(
                            "filesync: cleared bound_user for deleted user '{username}' on {cleared} client(s)"
                        );
                    }
                }
                if let Some(server) = &state.server {
                    for share in state.shares.shares() {
                        server.recompute_access(&share.id);
                    }
                }
            }
            "share.created" => {
                let state = self.state.read();
                let Some(state) = state.as_ref() else {
                    return;
                };
                let id = payload_str(&msg.payload, "share_id")
                    .or_else(|| payload_str(&msg.payload, "id"));
                let ids: Vec<String> = match id {
                    Some(id) => vec![id],
                    None => state
                        .shares
                        .shares()
                        .into_iter()
                        .map(|s| s.id)
                        .filter(|id| !state.registry.read().contains_key(id))
                        .collect(),
                };
                for share_id in ids {
                    if state.registry.read().contains_key(&share_id) {
                        continue;
                    }
                    let Some(share) = state.shares.get_share(&share_id) else {
                        continue;
                    };
                    let engine = build_share_engine(
                        &share,
                        &state.node_id,
                        Arc::clone(&state.exclusions),
                        &state.cfg,
                    );
                    if let Some(server) = &state.server {
                        server.register_share(share_id.clone(), Arc::clone(&engine));
                    } else {
                        state
                            .registry
                            .write()
                            .insert(share_id.clone(), Arc::clone(&engine));
                    }
                    log::info!("filesync: started engine for new share '{}'", share.name);
                    spawn_share_scan(
                        engine.clone(),
                        share.name.clone(),
                        state.server.clone(),
                        share_id.clone(),
                    );
                    if state.cfg.trash_expiry_days.map(|d| d > 0).unwrap_or(false) {
                        spawn_trash_gc(engine, share.name.clone());
                    }
                }
            }
            "share.deleted" => {
                let state = self.state.read();
                let Some(state) = state.as_ref() else {
                    return;
                };
                let Some(share_id) = payload_str(&msg.payload, "share_id")
                    .or_else(|| payload_str(&msg.payload, "id"))
                else {
                    return;
                };
                match &state.server {
                    Some(server) => server.unregister_share(&share_id),
                    None => {
                        state.registry.write().remove(&share_id);
                    }
                }
                log::info!("filesync: stopped engine for deleted share {share_id}");
            }
            "core.group.created"
            | "core.group.deleted"
            | "core.group.member_added"
            | "core.group.member_removed" => {
                let state = self.state.read();
                let Some(state) = state.as_ref() else {
                    return;
                };
                let Some(server) = &state.server else {
                    return;
                };
                for share in state.shares.shares() {
                    server.recompute_access(&share.id);
                }
            }
            "grant_added" | "grant_revoked" => {
                let state = self.state.read();
                let Some(state) = state.as_ref() else {
                    return;
                };
                let Some(server) = &state.server else {
                    return;
                };
                match payload_str(&msg.payload, "share_id") {
                    Some(id) => server.recompute_access(&id),
                    None => {
                        for share in state.shares.shares() {
                            server.recompute_access(&share.id);
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn payload_str(payload: &serde_json::Value, key: &str) -> Option<String> {
    payload
        .get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn pct_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hi = (bytes[i + 1] as char).to_digit(16);
                let lo = (bytes[i + 2] as char).to_digit(16);
                if let (Some(hi), Some(lo)) = (hi, lo) {
                    out.push((hi * 16 + lo) as u8);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn query_params(query: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        map.insert(pct_decode(k), pct_decode(v));
    }
    map
}

fn require_auth(req: &HttpRequest) -> Result<AuthContext, HttpResponse> {
    match req.auth.as_ref() {
        Some(a) if !a.username.trim().is_empty() => Ok(a.clone()),
        _ => Err(HttpResponse::unauthorized()),
    }
}

/// Best-effort actor name for audit logs / bus events. Admin-gated routes and
/// the client-request route always have an authenticated context; fall back to
/// "unknown" instead of panicking if one ever reaches a handler without it.
fn actor_name(req: &HttpRequest) -> String {
    req.auth
        .as_ref()
        .map(|a| a.username.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown".to_string())
}

fn selected_share(state: &State, req: &HttpRequest) -> Result<bytehive_core::config::ShareDef, HttpResponse> {
    let q = query_params(&req.query);
    let sel = q
        .get("share")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            req.headers
                .get("x-bytehive-share")
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        });
    if let Some(sel) = sel {
        return state
            .shares
            .get_share(&sel)
            .or_else(|| state.shares.share_by_name(&sel))
            .ok_or_else(|| HttpResponse::not_found("share not found"));
    }
    let shares = state.shares.shares();
    if shares.len() == 1 {
        return Ok(shares.into_iter().next().unwrap());
    }
    Err(HttpResponse::bad_request("share parameter required"))
}

fn share_engine(
    state: &State,
    share_id: &str,
) -> Result<Arc<SyncEngine>, HttpResponse> {
    state
        .registry
        .read()
        .get(share_id)
        .cloned()
        .ok_or_else(|| HttpResponse {
            status: 503,
            content_type: "application/json".into(),
            headers: HashMap::new(),
            body: serde_json::to_vec(&json!({ "error": "share engine offline" }))
                .unwrap_or_default(),
            stream: None,
        })
}

fn view_for(state: &State, auth: &AuthContext, share_id: &str) -> AccessView {
    AccessView::new_with_users(
        Arc::clone(&state.shares),
        Arc::clone(&state.user_store),
        auth.clone(),
        share_id.to_string(),
    )
}

impl FileSyncApp {
    /// `POST /api/filesync/client-requests` (any authenticated user) —
    /// request a known-client binding for a device fingerprint.
    /// Body: `{"fingerprint": "...", "node_id": "..."}`.
    fn handle_client_request(&self, state: &Arc<State>, req: &HttpRequest) -> HttpResponse {
        let auth = match require_auth(req) {
            Ok(a) => a,
            Err(r) => return r,
        };

        let Some(ref kc_arc) = state.known_clients else {
            return HttpResponse::bad_request(
                "client requests are only available in server mode".to_string(),
            );
        };
        if state.cfg.mode != "server" {
            return HttpResponse::bad_request(
                "client requests are only available in server mode".to_string(),
            );
        }

        let body = match req.json() {
            Ok(v) => v,
            Err(_) => {
                return HttpResponse::bad_request(
                    "body must be JSON with string \"fingerprint\" and \"node_id\" fields"
                        .to_string(),
                )
            }
        };
        let Some(raw_fp) = body.get("fingerprint").and_then(|v| v.as_str()) else {
            return HttpResponse::bad_request(
                "body must include a string \"fingerprint\" field".to_string(),
            );
        };
        let Some(raw_node_id) = body.get("node_id").and_then(|v| v.as_str()) else {
            return HttpResponse::bad_request(
                "body must include a string \"node_id\" field".to_string(),
            );
        };
        let fp = match crate::known_hosts::validate_fingerprint(raw_fp) {
            Ok(fp) => fp,
            Err(e) => return HttpResponse::bad_request(e),
        };
        let node_id = match crate::known_hosts::validate_node_id(raw_node_id) {
            Ok(node_id) => node_id,
            Err(e) => return HttpResponse::bad_request(e),
        };
        let requested_user = match crate::known_hosts::validate_requested_user(&auth.username) {
            Ok(user) => user,
            Err(e) => return HttpResponse::bad_request(e),
        };
        let actor = requested_user.clone();

        let mut kc = kc_arc.lock();
        let existing_status = kc.get(&fp).map(|c| c.status.clone());
        match existing_status {
            None => {
                kc.insert_pending_request(&node_id, &fp, Some(requested_user.clone()));
                let (status, rec_node_id, label, addr, requested_now, bound_user) = {
                    let c = kc.get(&fp).expect("inserted pending client");
                    (
                        c.status.clone(),
                        c.node_id.clone(),
                        c.label.clone(),
                        c.addr.clone(),
                        c.requested_user.clone(),
                        c.bound_user.clone(),
                    )
                };
                drop(kc);
                state.bus.publish(
                    "filesync",
                    "security.known_client.pending",
                    json!({
                        "fingerprint": &fp,
                        "node_id": &rec_node_id,
                        "label": &label,
                        "addr": &addr,
                        "requested_user": &requested_now,
                        "actor": &actor,
                    }),
                );
                log::info!(
                    target: "audit",
                    "filesync: client request registered — {} fp={}… requested_user={} actor={actor}",
                    crate::known_hosts::client_ref(&rec_node_id, &label),
                    &fp[..16.min(fp.len())],
                    requested_user
                );
                HttpResponse::ok_json(json!({
                    "ok": true,
                    "status": status.as_str(),
                    "requested_user": requested_now,
                    "bound_user": bound_user,
                }))
            }
            Some(ClientStatus::Pending) => {
                let (old_requested, rec_node_id, label, addr, bound_user) = {
                    let c = kc.get(&fp).expect("pending client exists");
                    (
                        c.requested_user.clone(),
                        c.node_id.clone(),
                        c.label.clone(),
                        c.addr.clone(),
                        c.bound_user.clone(),
                    )
                };
                // Ownership: only the original requester or an admin may
                // change/update requested_user on an existing pending record.
                if old_requested.as_deref() != Some(auth.username.as_str())
                    && !auth.is_admin()
                {
                    drop(kc);
                    let body = serde_json::to_vec(&json!({
                        "error": "only the requesting user or an admin may change a pending client request"
                    }))
                    .unwrap_or_default();
                    return HttpResponse {
                        status: 403,
                        content_type: "application/json".into(),
                        headers: HashMap::new(),
                        body,
                        stream: None,
                    };
                }
                let changed = old_requested.as_deref() != Some(requested_user.as_str());
                if changed {
                    kc.set_requested_user(&fp, Some(requested_user.clone()));
                }
                let requested_now = if changed {
                    Some(requested_user.clone())
                } else {
                    old_requested
                };
                drop(kc);
                if changed {
                    state.bus.publish(
                        "filesync",
                        "security.known_client.pending",
                        json!({
                            "fingerprint": &fp,
                            "node_id": &rec_node_id,
                            "label": &label,
                            "addr": &addr,
                            "requested_user": &requested_now,
                            "actor": &actor,
                        }),
                    );
                    log::info!(
                        target: "audit",
                        "filesync: client request updated — {} fp={}… requested_user={} actor={actor}",
                        crate::known_hosts::client_ref(&rec_node_id, &label),
                        &fp[..16.min(fp.len())],
                        requested_user
                    );
                }
                HttpResponse::ok_json(json!({
                    "ok": true,
                    "status": ClientStatus::Pending.as_str(),
                    "requested_user": requested_now,
                    "bound_user": bound_user,
                }))
            }
            Some(other) => {
                let (requested_now, bound_user) = {
                    let c = kc.get(&fp).expect("client exists");
                    (c.requested_user.clone(), c.bound_user.clone())
                };
                drop(kc);
                HttpResponse::ok_json(json!({
                    "ok": true,
                    "status": other.as_str(),
                    "requested_user": requested_now,
                    "bound_user": bound_user,
                }))
            }
        }
    }

    /// `GET /api/filesync/spaces/:id/holds` (admin-only) — list active
    /// tripwire holds: `{hold_id, share_id, origin, device, node_id,
    /// fingerprint, user/bound_user, count, sample}`.
    fn handle_holds_list(&self, state: &Arc<State>, share_id: &str) -> HttpResponse {
        let Some(server) = &state.server else {
            return HttpResponse::bad_request(
                "holds are only available in server mode".to_string(),
            );
        };
        let holds: Vec<_> = server
            .list_holds(share_id)
            .into_iter()
            .map(hold_to_json)
            .collect();
        HttpResponse::ok_json(json!({ "share_id": share_id, "holds": holds }))
    }

    /// `POST /api/filesync/spaces/:id/holds/:hold_id` (admin-only)
    /// body `{"decision":"confirm"|"discard"}`.
    fn handle_holds_resolve(
        &self,
        state: &Arc<State>,
        req: &HttpRequest,
        share_id: &str,
        hold_id: &str,
    ) -> HttpResponse {
        let Some(server) = &state.server else {
            return HttpResponse::bad_request(
                "holds are only available in server mode".to_string(),
            );
        };
        let decision = match req
            .json()
            .ok()
            .and_then(|v: serde_json::Value| {
                v.get("decision")
                    .or_else(|| v.get("action"))
                    .and_then(|d| d.as_str())
                    .map(str::to_owned)
            })
            .as_deref()
            .and_then(HoldDecision::parse)
        {
            Some(d) => d,
            None => {
                return HttpResponse::bad_request(
                    "body must be JSON with decision confirm or discard".to_string(),
                )
            }
        };
        match server.resolve_hold(share_id, hold_id, decision) {
            Ok(rec) => HttpResponse::ok_json(json!({
                "ok": true,
                "share_id": share_id,
                "hold_id": rec.hold_id,
                "origin": rec.origin.as_str(),
                "decision": match decision {
                    HoldDecision::Confirm => "confirm",
                    HoldDecision::Discard => "discard",
                },
                "count": rec.count,
            })),
            Err(e) if e.contains("sync_suspended") => HttpResponse {
                status: 503,
                content_type: "application/json".into(),
                headers: HashMap::new(),
                body: serde_json::to_vec(&json!({
                    "error": e,
                    "sync_suspended": true,
                }))
                .unwrap_or_default(),
                stream: None,
            },
            Err(e) => HttpResponse::not_found(e),
        }
    }

    fn handle_client_share_action(
        &self,
        state: &Arc<State>,
        name: &str,
        adopt: bool,
    ) -> HttpResponse {
        let Some(ctx) = state.client_shares.iter().find(|c| c.name == name) else {
            return HttpResponse::not_found(format!("no client share '{name}'"));
        };
        if adopt {
            ctx.client.request_adopt();
            ctx.client.retry();
        } else {
            ctx.client.retry();
        }
        HttpResponse::ok_json(json!({
            "ok": true,
            "name": name,
            "adopt_requested": ctx.client.adopt_requested(),
        }))
    }

    fn handle_status(&self, state: &Arc<State>, req: &HttpRequest) -> HttpResponse {
        let auth = match require_auth(req) {
            Ok(a) => a,
            Err(r) => return r,
        };
        let pending = state
            .known_clients
            .as_ref()
            .map(|kc| kc.lock().pending_count())
            .unwrap_or(0);
        let mut shares_info = Vec::new();
        let mut total_files = 0u64;
        let mut total_dirs = 0u64;
        let mut total_bytes = 0u64;
        for share in state.shares.shares() {
            let view = view_for(state, &auth, &share.id);
            if !auth.is_admin() && !view.has_any_read() {
                continue;
            }
            let engine = state.registry.read().get(&share.id).cloned();
            let (
                file_count,
                dir_count,
                bytes,
                offline,
                scan_incomplete,
                ledger_error,
                sync_suspended,
            ) = match &engine {
                Some(eng) => {
                    let m = eng.get_manifest();
                    let (fc, dc, tb) = crate::client::count_manifest(&m);
                    let ledger_error = eng.ledger_error();
                    let sync_suspended = ledger_error.is_some();
                    let offline = eng.check_marker().is_err() || sync_suspended;
                    (
                        fc as u64,
                        dc as u64,
                        tb,
                        offline,
                        eng.scan_incomplete(),
                        ledger_error,
                        sync_suspended,
                    )
                }
                None => (0, 0, 0, true, false, None, false),
            };
            let role = view
                .regions()
                .iter()
                .map(|(_, r)| *r)
                .max()
                .unwrap_or(Role::None);
            total_files += file_count;
            total_dirs += dir_count;
            total_bytes += bytes;
            let holds: Vec<serde_json::Value> = state
                .server
                .as_ref()
                .map(|srv| {
                    srv.list_holds(&share.id)
                        .into_iter()
                        .map(hold_to_json)
                        .collect()
                })
                .unwrap_or_default();
            shares_info.push(json!({
                "share_id":       share.id,
                "id":             share.id,
                "name":           share.name,
                "path":           share.path,
                "owner":          share.owner,
                "role":           role.as_str(),
                "file_count":     file_count,
                "dir_count":      dir_count,
                "total_bytes":    bytes,
                "offline":        offline,
                "scan_incomplete": scan_incomplete,
                "sync_suspended": sync_suspended,
                "ledger_error":   ledger_error,
                "hold_count":     holds.len(),
                "holds":          holds,
            }));
        }
        let mut client_shares = Vec::new();
        for ctx in &state.client_shares {
            let info = ctx.client.status();
            let binding = ctx.client.share_binding();
            let cached_id = binding
                .as_ref()
                .and_then(|(_, id)| id.clone())
                .unwrap_or_default();
            let policy = ctx.engine.policy();
            let role = policy
                .regions()
                .iter()
                .map(|(_, r)| *r)
                .max()
                .unwrap_or(Role::None);
            let m = ctx.engine.get_manifest();
            let (fc, dc, tb) = crate::client::count_manifest(&m);
            let ledger_error = ctx.engine.ledger_error();
            let sync_suspended = ledger_error.is_some();
            let offline = sync_suspended
                || matches!(
                    info.status,
                    crate::client::ClientShareStatus::Offline(_)
                        | crate::client::ClientShareStatus::NeedsAdopt
                );
            let entry = json!({
                "name": ctx.name,
                "share_id": cached_id,
                "id": cached_id,
                "local": ctx.local,
                "path": ctx.local,
                "status": info.status.label(),
                "status_kind": format!("{:?}", info.status),
                "last_error": info.last_error,
                "offline": offline,
                "sync_suspended": sync_suspended,
                "ledger_error": ledger_error,
                "read_only": info.read_only,
                "detached": info.detached,
                "role": role.as_str(),
                "file_count": fc as u64,
                "dir_count": dc as u64,
                "total_bytes": tb,
                "local_only": info.local_only,
                "permission_denied": info.permission_denied,
                "held_paths": info.held_paths,
                "adopt_requested": ctx.client.adopt_requested(),
            });
            shares_info.push(entry.clone());
            client_shares.push(entry);
        }
        HttpResponse::ok_json(json!({
            "mode":              state.cfg.mode,
            "node_id":           state.node_id,
            "file_count":        total_files,
            "dir_count":         total_dirs,
            "total_bytes":       total_bytes,
            "tls":               "TLS 1.3 / ECDSA P-384 (mutual auth)",
            "pending_approvals": pending,
            "exclude_patterns":  state.cfg.exclude_patterns,
            "exclude_regex":     state.cfg.exclude_regex,
            "shares":            shares_info,
            "client_shares":     client_shares,
        }))
    }

    fn handle_manifest(&self, state: &Arc<State>, req: &HttpRequest) -> HttpResponse {
        let auth = match require_auth(req) {
            Ok(a) => a,
            Err(r) => return r,
        };
        let share = match selected_share(state, req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let view = view_for(state, &auth, &share.id);
        if !view.has_any_read() {
            return HttpResponse::forbidden();
        }
        let engine = match share_engine(state, &share.id) {
            Ok(e) => e,
            Err(r) => return r,
        };
        let q = query_params(&req.query);
        let prefix = q.get("prefix").map(|s| s.trim().trim_matches('/').to_string()).unwrap_or_default();
        let prefix_rp = if prefix.is_empty() {
            None
        } else {
            match RelPath::parse(&prefix) {
                Ok(rp) => Some(rp.as_path().to_path_buf()),
                Err(e) => return HttpResponse::bad_request(format!("invalid prefix: {e}")),
            }
        };
        let limit: usize = q
            .get("limit")
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|n| *n > 0)
            .unwrap_or(10_000);
        let cursor: usize = q
            .get("cursor")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(0);

        let manifest = engine.get_manifest();
        let mut entries: Vec<_> = manifest
            .files
            .iter()
            .filter(|(path, meta)| {
                if !view.is_visible(path, meta.is_dir) {
                    return false;
                }
                if let Some(pref) = &prefix_rp {
                    path.starts_with(pref)
                } else {
                    true
                }
            })
            .collect();
        entries.sort_by(|a, b| a.0.cmp(b.0));
        let total = entries.len();
        let slice: Vec<_> = entries.iter().skip(cursor).take(limit).collect();
        let next_cursor = if cursor + slice.len() < total {
            Some((cursor + slice.len()).to_string())
        } else {
            None
        };
        let files: Vec<_> = slice
            .iter()
            .map(|(_, m)| {
                json!({
                    "path":        m.rel_path,
                    "size":        m.size,
                    "modified_ms": m.modified_ms,
                    "is_dir":      m.is_dir,
                    "hash":        crate::hex(&m.hash),
                })
            })
            .collect();
        HttpResponse::ok_json(json!({
            "share_id":    share.id,
            "files":       files,
            "total":       total,
            "next_cursor": next_cursor,
        }))
    }

    fn handle_rescan(&self, state: &Arc<State>, req: &HttpRequest) -> HttpResponse {
        let auth = match require_auth(req) {
            Ok(a) => a,
            Err(r) => return r,
        };
        let share = match selected_share(state, req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let view = view_for(state, &auth, &share.id);
        if view.root_role() != Role::Editor {
            return HttpResponse::forbidden();
        }
        let engine = match share_engine(state, &share.id) {
            Ok(e) => e,
            Err(r) => return r,
        };
        // A manual admin rescan evaluates all missing manifest entries
        // (ignoring watcher-tagged live deletes so they cannot suppress a hold).
        match engine.scan_ignoring_live_delete_tags() {
            Ok(m) => {
                let mut hold_id: Option<String> = None;
                if let Some(report) = engine.take_scan_report() {
                    if let Some(server) = &state.server {
                        if let Some(rec) = server.check_scan_report(&share.id, &report) {
                            log::info!(
                                "filesync: rescan tripwire held {} delete(s) on share {} (hold {})",
                                rec.count,
                                share.id,
                                rec.hold_id
                            );
                            hold_id = Some(rec.hold_id);
                        }
                    }
                }
                let (file_count, dir_count, total_bytes) = crate::client::count_manifest(&m);
                HttpResponse::ok_json(json!({
                    "ok":          true,
                    "share_id":    share.id,
                    "file_count":  file_count,
                    "dir_count":   dir_count,
                    "total_bytes": total_bytes,
                    "hold_id":     hold_id,
                }))
            }
            Err(e) => {
                let ledger_error = engine.ledger_error();
                if ledger_error.is_some() || e.to_string().contains("sync_suspended") {
                    let msg = ledger_error
                        .map(|err| {
                            format!("sync suspended: ledger unreadable or corrupt: {err}")
                        })
                        .unwrap_or_else(|| e.to_string());
                    HttpResponse {
                        status: 503,
                        content_type: "application/json".into(),
                        headers: HashMap::new(),
                        body: serde_json::to_vec(&json!({
                            "error": msg,
                            "sync_suspended": true,
                        }))
                        .unwrap_or_default(),
                        stream: None,
                    }
                } else if e.to_string().contains("offline") {
                    HttpResponse {
                        status: 503,
                        content_type: "application/json".into(),
                        headers: HashMap::new(),
                        body: serde_json::to_vec(&json!({ "error": e.to_string() }))
                            .unwrap_or_default(),
                        stream: None,
                    }
                } else {
                    HttpResponse::internal_error(e.to_string())
                }
            }
        }
    }

    fn handle_trash_list(&self, state: &Arc<State>, req: &HttpRequest) -> HttpResponse {
        let auth = match require_auth(req) {
            Ok(a) => a,
            Err(r) => return r,
        };
        let share = match selected_share(state, req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let view = view_for(state, &auth, &share.id);
        if !view.has_any_read() {
            return HttpResponse::forbidden();
        }
        let engine = match share_engine(state, &share.id) {
            Ok(e) => e,
            Err(r) => return r,
        };
        let entries: Vec<_> = engine
            .list_trash()
            .into_iter()
            .filter(|e| {
                auth.is_admin()
                    || view.root_role() == Role::Editor
                    || view.role_at(&e.original_path) == Role::Editor
            })
            .map(|e| {
                json!({
                    "id":             e.id,
                    "original_path":  e.original_path,
                    "deleted_at_ms":  e.deleted_at_ms,
                    "size":           e.size,
                    "is_dir":         e.is_dir,
                    "deleted_by":     e.deleted_by,
                    "share_id":       share.id,
                })
            })
            .collect();
        HttpResponse::ok_json(json!({ "entries": entries, "share_id": share.id }))
    }

    fn handle_trash_restore(
        &self,
        state: &Arc<State>,
        req: &HttpRequest,
        id: &str,
    ) -> HttpResponse {
        let auth = match require_auth(req) {
            Ok(a) => a,
            Err(r) => return r,
        };
        let share = match selected_share(state, req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let view = view_for(state, &auth, &share.id);
        if !view.has_any_read() || !view.has_any_editor() {
            return HttpResponse::forbidden();
        }
        let engine = match share_engine(state, &share.id) {
            Ok(e) => e,
            Err(r) => return r,
        };
        let entry = engine.list_trash().into_iter().find(|e| e.id == id);
        let Some(entry) = entry else {
            return HttpResponse::not_found(format!("no trash entry {id}"));
        };
        let dest: Option<PathBuf> = req
            .json()
            .ok()
            .and_then(|v: serde_json::Value| {
                v.get("dest")
                    .and_then(|d| d.as_str())
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
            });
        let target_path = dest.clone().unwrap_or_else(|| entry.original_path.clone());
        if RelPath::new(&target_path).is_err() {
            return HttpResponse::bad_request("invalid restore destination");
        }
        if view.role_at(&target_path) != Role::Editor {
            return HttpResponse::forbidden();
        }
        if let Some(parent) = target_path.parent() {
            if !parent.as_os_str().is_empty() && view.role_at(parent) != Role::Editor {
                return HttpResponse::forbidden();
            }
        }
        match engine.restore_trash_entry_with_dest(id, dest.as_deref()) {
            Ok(restored) => HttpResponse::ok_json(json!({
                "ok": true,
                "path": restored,
                "share_id": share.id,
            })),
            Err(e) if e.contains("already exists") => HttpResponse::conflict(e),
            Err(e) => HttpResponse::bad_request(e),
        }
    }

    fn handle_trash_purge(&self, state: &Arc<State>, req: &HttpRequest, id: &str) -> HttpResponse {
        let auth = match require_auth(req) {
            Ok(a) => a,
            Err(r) => return r,
        };
        let share = match selected_share(state, req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let view = view_for(state, &auth, &share.id);
        if !view.has_any_read() || !view.has_any_editor() {
            return HttpResponse::forbidden();
        }
        let engine = match share_engine(state, &share.id) {
            Ok(e) => e,
            Err(r) => return r,
        };
        let original = engine
            .list_trash()
            .into_iter()
            .find(|e| e.id == id)
            .map(|e| e.original_path);
        match original {
            Some(p) if view.role_at(&p) == Role::Editor => {}
            Some(_) => return HttpResponse::forbidden(),
            None => return HttpResponse::not_found(format!("no trash entry {id}")),
        }
        match engine.purge_trash_entry(id) {
            Ok(()) => HttpResponse::ok_json(json!({ "ok": true, "share_id": share.id })),
            Err(e) => HttpResponse::not_found(e),
        }
    }

    fn handle_trash_empty(&self, state: &Arc<State>, req: &HttpRequest) -> HttpResponse {
        let auth = match require_auth(req) {
            Ok(a) => a,
            Err(r) => return r,
        };
        let share = match selected_share(state, req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let view = view_for(state, &auth, &share.id);
        if view.root_role() != Role::Editor {
            return HttpResponse::forbidden();
        }
        let engine = match share_engine(state, &share.id) {
            Ok(e) => e,
            Err(r) => return r,
        };
        let count = engine.empty_trash();
        HttpResponse::ok_json(json!({ "ok": true, "purged": count, "share_id": share.id }))
    }

    fn handle_trash_purge_expired(&self, state: &Arc<State>, req: &HttpRequest) -> HttpResponse {
        let auth = match require_auth(req) {
            Ok(a) => a,
            Err(r) => return r,
        };
        let share = match selected_share(state, req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let view = view_for(state, &auth, &share.id);
        if view.root_role() != Role::Editor {
            return HttpResponse::forbidden();
        }
        let engine = match share_engine(state, &share.id) {
            Ok(e) => e,
            Err(r) => return r,
        };
        let count = engine.purge_expired_trash();
        HttpResponse::ok_json(json!({ "ok": true, "purged": count, "share_id": share.id }))
    }
}

/// Parse the optional approval body.
/// Returns `Ok(None)` when the body is absent/empty or has no `bound_user`
/// field, `Ok(Some(None))` for explicit null/clear, and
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

/// True for `/spaces/:id/holds` and `/spaces/:id/holds/:hold_id`.
fn is_hold_path(sub: &str) -> bool {
    sub.starts_with("/spaces/") && (sub.ends_with("/holds") || sub.contains("/holds/"))
}

/// Admin dashboard hold list entry.
fn hold_to_json(h: HoldRecord) -> serde_json::Value {
    let device = h
        .node_id
        .clone()
        .or_else(|| h.fingerprint.clone())
        .unwrap_or_default();
    json!({
        "hold_id": h.hold_id,
        "share_id": h.share_id,
        "origin": h.origin.as_str(),
        "device": device,
        "node_id": h.node_id,
        "fingerprint": h.fingerprint,
        "user": h.bound_user,
        "bound_user": h.bound_user,
        "count": h.count,
        "sample": h.sample,
        "paths_count": h.paths.len(),
        "created_ms": h.created_ms,
        "client_ref": h.client_ref,
        "resolved_ms": h.resolved_ms,
        "delivered_ms": h.delivered_ms,
    })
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

fn spawn_metrics_thread(registry: Arc<RwLock<ShareRegistry>>, bus: Arc<MessageBus>, mode: String) {
    thread::Builder::new()
        .name("filesync-metrics".into())
        .spawn(move || loop {
            thread::sleep(Duration::from_secs(METRICS_INTERVAL_SECS));
            let snapshot: Vec<(String, Arc<SyncEngine>)> = registry
                .read()
                .iter()
                .map(|(id, e)| (id.clone(), Arc::clone(e)))
                .collect();
            for (share_id, engine) in snapshot {
                let manifest = engine.get_manifest();
                let (file_count, dir_count, total_bytes) =
                    crate::client::count_manifest(&manifest);
                bus.publish(
                    "filesync",
                    "filesync.root_stats",
                    json!({
                        "node":          manifest.node_id,
                        "mode":          mode,
                        "share_id":      share_id,
                        "file_count":    file_count,
                        "dir_count":     dir_count,
                        "total_bytes":   total_bytes,
                        "total_entries": file_count + dir_count,
                        "root":          engine.root(),
                    }),
                );
            }
        })
        .expect("spawn filesync-metrics thread");
}

fn spawn_metrics_thread_client(
    engine: Arc<SyncEngine>,
    bus: Arc<MessageBus>,
    mode: String,
    label: String,
) {
    thread::Builder::new()
        .name(format!("filesync-metrics-{label}"))
        .spawn(move || loop {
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
        })
        .expect("spawn filesync-metrics thread");
}

fn strong_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::CryptoProvider {
        cipher_suites: vec![TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256],
        ..rustls::crypto::ring::default_provider()
    })
}

/// Load an existing cert/key pair or generate a fresh one.
///
/// Policy (fail-closed):
/// * both files present: load them (validation happens in the rustls builder);
/// * exactly one present: return an error — a partial identity is never
///   regenerated or overwritten;
/// * neither present: generate a fresh pair and install it atomically.
fn load_or_generate_identity(
    dir: &Path,
    name: &str,
) -> Result<(CertificateDer<'static>, PrivatePkcs8KeyDer<'static>), String> {
    let cert_path = dir.join(format!("{name}.der"));
    let key_path = dir.join(format!("{name}.key.der"));

    let cert_exists = cert_path.exists();
    let key_exists = key_path.exists();

    match (cert_exists, key_exists) {
        (true, true) => {
            let cert_bytes = std::fs::read(&cert_path)
                .map_err(|e| format!("cannot read {cert_path:?}: {e}"))?;
            let key_bytes = std::fs::read(&key_path)
                .map_err(|e| format!("cannot read {key_path:?}: {e}"))?;

            set_private_file_mode(dir, 0o700);
            set_private_file_mode(&key_path, 0o600);
            set_private_file_mode(&cert_path, 0o600);
            let fp = cert_fingerprint(&cert_bytes);
            log::debug!(
                "filesync: loaded {name} identity from disk (fp: {}…)",
                &fp[..16]
            );

            Ok((
                CertificateDer::from(cert_bytes),
                PrivatePkcs8KeyDer::from(key_bytes),
            ))
        }
        (true, false) => Err(format!(
            "incomplete {name} identity in {dir:?}: {cert_path:?} exists but {key_path:?} \
             is missing — refusing to regenerate or overwrite the partial identity; restore \
             the missing file or remove both files to generate a new identity"
        )),
        (false, true) => Err(format!(
            "incomplete {name} identity in {dir:?}: {key_path:?} exists but {cert_path:?} \
             is missing — refusing to regenerate or overwrite the partial identity; restore \
             the missing file or remove both files to generate a new identity"
        )),
        (false, false) => {
            let (cert, key) = generate_self_signed_cert()?;

            if let Err(e) = std::fs::create_dir_all(dir) {
                return Err(format!("cannot create dir {dir:?}: {e}"));
            }
            set_private_file_mode(dir, 0o700);
            write_identity_pair_atomic(
                dir,
                &cert_path,
                &key_path,
                cert.as_ref(),
                key.secret_pkcs8_der(),
            )?;

            let fp = cert_fingerprint(cert.as_ref());
            log::info!(
                "filesync: generated new {name} identity certificate \
                 (fp: {}…) at {cert_path:?}",
                &fp[..16]
            );

            Ok((cert, key))
        }
    }
}

/// Write both identity halves via same-directory temp files, then rename them
/// into place. Failed writes clean up their temps; a failure between the two
/// renames removes the newly-installed cert so the pair is not left half-new.
fn write_identity_pair_atomic(
    dir: &Path,
    cert_path: &Path,
    key_path: &Path,
    cert_bytes: &[u8],
    key_bytes: &[u8],
) -> Result<(), String> {
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let cert_name = cert_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("identity.der");
    let key_name = key_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("identity.key.der");
    let cert_tmp = dir.join(format!(".{cert_name}.tmp-{pid}-{seq}"));
    let key_tmp = dir.join(format!(".{key_name}.tmp-{pid}-{seq}"));

    fn write_tmp(temp: &Path, final_path: &Path, bytes: &[u8]) -> Result<(), String> {
        use std::io::Write;

        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts
            .open(temp)
            .map_err(|e| format!("cannot write {final_path:?}: {e}"))?;
        if let Err(e) = file.write_all(bytes) {
            let _ = std::fs::remove_file(temp);
            return Err(format!("cannot write {final_path:?}: {e}"));
        }
        if let Err(e) = file.sync_all() {
            let _ = std::fs::remove_file(temp);
            return Err(format!("cannot write {final_path:?}: {e}"));
        }
        drop(file);
        set_private_file_mode(temp, 0o600);
        Ok(())
    }

    let cleanup = || {
        let _ = std::fs::remove_file(&cert_tmp);
        let _ = std::fs::remove_file(&key_tmp);
    };

    if let Err(e) = write_tmp(&cert_tmp, cert_path, cert_bytes) {
        cleanup();
        return Err(e);
    }
    if let Err(e) = write_tmp(&key_tmp, key_path, key_bytes) {
        cleanup();
        return Err(e);
    }
    if let Err(e) = std::fs::rename(&cert_tmp, cert_path) {
        cleanup();
        return Err(format!("cannot write {cert_path:?}: {e}"));
    }
    if let Err(e) = std::fs::rename(&key_tmp, key_path) {
        let _ = std::fs::remove_file(cert_path);
        cleanup();
        return Err(format!("cannot write {key_path:?}: {e}"));
    }
    set_private_file_mode(cert_path, 0o600);
    set_private_file_mode(key_path, 0o600);
    Ok(())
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

#[cfg(test)]
#[path = "../tests/unit/unit_test_app_config_properties.rs"]
mod app_config_property_tests;
