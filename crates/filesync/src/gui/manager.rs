use crate::client::{Client, ClientShareStatus, SharedClientStatus};
use crate::exclusions::{ExclusionConfig, Exclusions};
use crate::gui::config::{GuiConfig, GuiShareConfig};
use crate::gui::state::{
    ConnectionStatus, ShareStatusItem, SharedState, TrashItem,
};
use crate::quarantine;
use crate::sync_engine::SyncEngine;
use crate::timestamp_id;
use crate::transport::is_heartbeat_timeout;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

pub struct SyncManager {
    pub state: SharedState,
    paused: Arc<AtomicBool>,
    stopped: Arc<AtomicBool>,
    /// Per-share engines keyed by share name.
    engines: Arc<parking_lot::RwLock<HashMap<String, Arc<SyncEngine>>>>,
    clients: Arc<parking_lot::RwLock<HashMap<String, Arc<Client>>>>,
    statuses: Arc<parking_lot::RwLock<HashMap<String, SharedClientStatus>>>,
    locals: Arc<parking_lot::RwLock<HashMap<String, PathBuf>>>,
    order: Arc<parking_lot::RwLock<Vec<String>>>,
    retry_flags: Arc<parking_lot::RwLock<HashMap<String, Arc<AtomicBool>>>>,
    threads: Arc<parking_lot::Mutex<Vec<thread::JoinHandle<()>>>>,
}

impl SyncManager {
    pub fn new(state: SharedState) -> Self {
        Self {
            state,
            paused: Arc::new(AtomicBool::new(false)),
            stopped: Arc::new(AtomicBool::new(false)),
            engines: Arc::new(parking_lot::RwLock::new(HashMap::new())),
            clients: Arc::new(parking_lot::RwLock::new(HashMap::new())),
            statuses: Arc::new(parking_lot::RwLock::new(HashMap::new())),
            locals: Arc::new(parking_lot::RwLock::new(HashMap::new())),
            order: Arc::new(parking_lot::RwLock::new(Vec::new())),
            retry_flags: Arc::new(parking_lot::RwLock::new(HashMap::new())),
            threads: Arc::new(parking_lot::Mutex::new(Vec::new())),
        }
    }

    pub fn start(&self, cfg: GuiConfig) {
        self.start_with_config_root(cfg, GuiConfig::config_dir());
    }

    /// Start shares using an explicit config root instead of the process-wide
    /// `GuiConfig::config_dir()`. Used by tests to stay hermetic, and by any
    /// caller that manages its own config location.
    pub fn start_with_config_root(&self, cfg: GuiConfig, config_root: PathBuf) {
        let exclusions = Arc::new(Exclusions::compile(&ExclusionConfig {
            exclude_patterns: cfg.exclude_patterns.clone(),
            exclude_regex: cfg.exclude_regex.clone(),
        }));
        let identity_dir: PathBuf = config_root.join("filesync");
        let mut order = Vec::new();
        for share in cfg.shares.clone() {
            let engine = match self.build_engine(&share, exclusions.clone()) {
                Ok(e) => e,
                Err(e) => {
                    self.state
                        .write()
                        .log_event(format!("Share '{}' failed to start: {e}", share.name));
                    continue;
                }
            };
            let client = Arc::new(Client::new_standalone(
                engine.clone(),
                share.server_addr.clone(),
                identity_dir.clone(),
                Some(self.state.clone()),
            ));
            client.set_share_binding(
                share.name.clone(),
                if share.share_id.trim().is_empty() {
                    None
                } else {
                    Some(share.share_id.trim().to_string())
                },
            );
            client.set_adopt_requested(share.adopt);
            let cache_root = config_root.clone();
            client.set_share_cache_callback(Arc::new(move |name: &str, id: &str| {
                if let Some(mut cfg) = GuiConfig::load_from_dir(&cache_root) {
                    if let Some(s) = cfg.shares.iter_mut().find(|s| s.name == name) {
                        if s.share_id != id {
                            s.share_id = id.to_string();
                            if let Err(e) = cfg.save_to_dir(&cache_root) {
                                log::warn!("gui: cache share_id failed: {e}");
                            }
                        }
                    }
                }
            }));
            {
                let status = client.status_handle();
                self.statuses.write().insert(share.name.clone(), status);
            }
            {
                let mut st = self.state.write();
                st.status = ConnectionStatus::Disconnected;
            }
            self.engines
                .write()
                .insert(share.name.clone(), engine.clone());
            self.clients
                .write()
                .insert(share.name.clone(), client.clone());
            self.locals
                .write()
                .insert(share.name.clone(), share.local.clone());
            let retry = Arc::new(AtomicBool::new(false));
            self.retry_flags
                .write()
                .insert(share.name.clone(), retry.clone());
            order.push(share.name.clone());

            let state = self.state.clone();
            let paused = self.paused.clone();
            let stopped = self.stopped.clone();
            let handle = thread::Builder::new()
                .name(format!("gui-share-{}", share.name))
                .spawn(move || {
                    share_session_loop(
                        share,
                        engine,
                        client,
                        state,
                        paused,
                        stopped,
                        retry,
                    );
                })
                .expect("spawn share session loop");
            self.threads.lock().push(handle);
        }
        *self.order.write() = order;
        self.refresh_share_statuses();
    }

    fn build_engine(
        &self,
        share: &GuiShareConfig,
        exclusions: Arc<Exclusions>,
    ) -> Result<Arc<SyncEngine>, String> {
        let _ = quarantine::resume_binding(&share.local);
        let node_id = format!("gui-{:x}", timestamp_id());
        let engine = Arc::new(SyncEngine::new(
            share.local.clone(),
            node_id,
            exclusions,
        ));
        Ok(engine)
    }

    pub fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        for client in self.clients.read().values() {
            client.shutdown();
        }
    }

    pub fn pause(&self) {
        self.paused.store(true, Ordering::SeqCst);
        self.state.write().status = ConnectionStatus::Paused;
        self.state.write().log_event("Sync paused by user.");
    }

    pub fn resume(&self) {
        self.paused.store(false, Ordering::SeqCst);
        self.state.write().log_event("Sync resumed.");
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::SeqCst)
    }

    /// Current engine handle (first configured share).
    pub fn engine_handle(&self) -> Option<Arc<SyncEngine>> {
        let order = self.order.read();
        if let Some(name) = order.first() {
            if let Some(e) = self.engines.read().get(name) {
                return Some(Arc::clone(e));
            }
        }
        self.engines.read().values().next().cloned()
    }

    pub fn engine_for(&self, name: &str) -> Option<Arc<SyncEngine>> {
        self.engines.read().get(name).cloned()
    }

    pub fn engine_names(&self) -> Vec<String> {
        self.order.read().clone()
    }

    /// Explicit Adopt for a share's local folder (GUI button / API).
    pub fn adopt_share(&self, name: &str) -> bool {
        let Some(client) = self.clients.read().get(name).cloned() else {
            return false;
        };
        client.request_adopt();
        client.retry();
        if let Some(flag) = self.retry_flags.read().get(name) {
            flag.store(true, Ordering::SeqCst);
        }
        self.state
            .write()
            .log_event(format!("Adopt requested for share '{name}'."));
        self.refresh_share_statuses();
        true
    }

    /// Retry a share after Offline / Revoked / hard error.
    pub fn retry_share(&self, name: &str) -> bool {
        let Some(client) = self.clients.read().get(name).cloned() else {
            return false;
        };
        client.retry();
        if let Some(flag) = self.retry_flags.read().get(name) {
            flag.store(true, Ordering::SeqCst);
        }
        self.state
            .write()
            .log_event(format!("Retry requested for share '{name}'."));
        self.refresh_share_statuses();
        true
    }

    /// Refresh the dashboard's per-share status snapshot.
    pub fn refresh_share_statuses(&self) {
        let order = self.order.read().clone();
        let statuses = self.statuses.read();
        let locals = self.locals.read();
        let clients = self.clients.read();
        let mut items = Vec::new();
        for name in &order {
            let Some(status) = statuses.get(name) else {
                continue;
            };
            let info = status.read().clone();
            let client = clients.get(name);
            let binding = client.and_then(|c| c.share_binding());
            let share_id = binding
                .and_then(|(_, id)| id)
                .unwrap_or_default();
            let adopt_requested = client.map(|c| c.adopt_requested()).unwrap_or(false);
            let kind = crate::gui::state::ShareStatusKind::from(&info.status);
            let can_adopt = kind == crate::gui::state::ShareStatusKind::NeedsAdopt;
            let can_retry = matches!(
                kind,
                crate::gui::state::ShareStatusKind::Offline
                    | crate::gui::state::ShareStatusKind::NeedsAdopt
                    | crate::gui::state::ShareStatusKind::Revoked
                    | crate::gui::state::ShareStatusKind::HardError
                    | crate::gui::state::ShareStatusKind::WaitingAdmin
            );
            items.push(ShareStatusItem {
                name: name.clone(),
                local: locals
                    .get(name)
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                share_id,
                kind,
                status_label: info.status.label().to_string(),
                local_only: info.local_only.len(),
                adopt_requested,
                can_adopt,
                can_retry,
            });
        }
        drop(clients);
        drop(locals);
        drop(statuses);
        self.state.write().shares = items;
    }

    /// Poll the primary engine's trash list and publish it to the snapshot.
    pub fn refresh_trash(&self) {
        let engine = match self.engine_handle() {
            Some(e) => e,
            None => return,
        };
        let items: Vec<TrashItem> = engine
            .list_trash()
            .iter()
            .map(trash_item_from)
            .collect();
        self.state.write().trash = items;
    }

    pub fn restore_trash_entry(
        &self,
        id: &str,
        dest: Option<&Path>,
    ) -> Result<PathBuf, String> {
        let engine = self
            .engine_handle()
            .ok_or_else(|| "Sync engine is not ready yet.".to_string())?;
        let dest_rel = engine.restore_trash_entry_with_dest(id, dest)?;
        {
            let mut s = self.state.write();
            s.log_event(format!("Trash entry restored to {dest_rel:?}"));
        }
        self.refresh_trash();
        Ok(dest_rel)
    }

    pub fn purge_trash_entry(&self, id: &str) -> Result<(), String> {
        let engine = self
            .engine_handle()
            .ok_or_else(|| "Sync engine is not ready yet.".to_string())?;
        engine.purge_trash_entry(id)?;
        {
            let mut s = self.state.write();
            s.log_event(format!("Trash entry {id} deleted forever."));
        }
        self.refresh_trash();
        Ok(())
    }

    pub fn empty_trash(&self) -> usize {
        let count = self.engine_handle().map(|e| e.empty_trash()).unwrap_or(0);
        if count > 0 {
            self.state
                .write()
                .log_event(format!("Trash emptied ({count} item(s))."));
        }
        self.refresh_trash();
        count
    }

    pub fn purge_expired_trash(&self) -> usize {
        let count = self
            .engine_handle()
            .map(|e| e.purge_expired_trash())
            .unwrap_or(0);
        if count > 0 {
            self.state
                .write()
                .log_event(format!("Purged {count} expired trash item(s)."));
        }
        self.refresh_trash();
        count
    }
}

fn trash_item_from(e: &bytehive_core::TrashEntry) -> TrashItem {
    TrashItem {
        id: e.id.clone(),
        original_path: e.original_path.to_string_lossy().into_owned(),
        size: e.size,
        deleted_at_ms: e.deleted_at_ms,
        is_dir: e.is_dir,
    }
}

/// Fetch the visible ShareList over a one-shot connection (GUI Add-share
/// picker). Uses the same client identity/TLS config as normal sessions.
pub fn fetch_available_shares(server_addr: &str) -> Result<Vec<crate::protocol::ShareListItem>, String> {
    let identity_dir = GuiConfig::config_dir().join("filesync");
    std::fs::create_dir_all(&identity_dir).map_err(|e| e.to_string())?;
    let tls = crate::app::build_client_tls_config(&identity_dir)
        .map_err(|e| format!("TLS config failed: {e}"))?;
    let node_id = format!("gui-picker-{:x}", timestamp_id());
    crate::client::fetch_share_list(server_addr, &identity_dir, tls, &node_id)
        .map_err(|e| e.to_string())
}

fn share_session_loop(
    share: GuiShareConfig,
    engine: Arc<SyncEngine>,
    client: Arc<Client>,
    state: SharedState,
    paused: Arc<AtomicBool>,
    stopped: Arc<AtomicBool>,
    retry: Arc<AtomicBool>,
) {
    let mut skip_wait = false;
    loop {
        if stopped.load(Ordering::SeqCst) {
            break;
        }
        if paused.load(Ordering::SeqCst) {
            thread::sleep(Duration::from_millis(250));
            continue;
        }

        retry.store(false, Ordering::SeqCst);
        {
            let mut s = state.write();
            s.status = ConnectionStatus::Connecting;
            s.log_event(format!(
                "[{}] Connecting to {} …",
                share.name, share.server_addr
            ));
        }

        let mut wait = Duration::from_secs(5);
        let mut hard_wait = false;
        match client.session() {
            Ok(()) => {
                let mut s = state.write();
                s.status = ConnectionStatus::Disconnected;
                s.log_event(format!("[{}] Session ended cleanly.", share.name));
            }
            Err(e) => {
                let msg = e.to_string();
                if is_heartbeat_timeout(&e) {
                    state
                        .write()
                        .log_event(format!("[{}] Heartbeat timeout — reconnecting immediately.", share.name));
                    skip_wait = true;
                }
                if msg.contains("unknown_cached_id") {
                    hard_wait = true;
                } else if msg.contains("share_offline") || msg.contains("needs_adopt") {
                    wait = Duration::from_secs(30);
                } else if msg.contains("access_revoked") || msg.contains("bind_forbidden") {
                    wait = Duration::from_secs(10);
                } else if msg.contains("tripwire_hold") {
                    wait = Duration::from_secs(10);
                }
                let mut s = state.write();
                let status = client.status();
                s.status = match status.status {
                    ClientShareStatus::HardError(_) | ClientShareStatus::Offline(_) => {
                        ConnectionStatus::Error(status.status.label().to_string())
                    }
                    ClientShareStatus::Revoked => ConnectionStatus::Error("Revoked".into()),
                    _ => ConnectionStatus::Error(msg.clone()),
                };
                s.log_event(format!("[{}] Connection error: {msg}", share.name));
            }
        }

        refresh_manifest_stats(&engine, &state);
        publish_trash(&engine, &state);

        if stopped.load(Ordering::SeqCst) {
            break;
        }
        if paused.load(Ordering::SeqCst) {
            continue;
        }
        if skip_wait {
            skip_wait = false;
            continue;
        }

        let deadline = Instant::now() + wait;
        while Instant::now() < deadline {
            if stopped.load(Ordering::SeqCst)
                || paused.load(Ordering::SeqCst)
                || retry.load(Ordering::SeqCst)
            {
                break;
            }
            if hard_wait {
                // Hard error: wait for explicit Retry (no auto-rebind).
                thread::sleep(Duration::from_millis(100));
                continue;
            }
            thread::sleep(Duration::from_millis(100));
        }
    }

    state.write().status = ConnectionStatus::Disconnected;
}

fn publish_trash(engine: &SyncEngine, state: &SharedState) {
    let items: Vec<TrashItem> = engine.list_trash().iter().map(trash_item_from).collect();
    state.write().trash = items;
}

pub fn refresh_manifest_stats(engine: &SyncEngine, state: &SharedState) {
    let manifest = engine.get_manifest();
    let mut file_count = 0usize;
    let mut dir_count = 0usize;
    let mut total_bytes: u64 = 0;
    for meta in manifest.files.values() {
        if meta.is_dir {
            dir_count += 1;
        } else {
            file_count += 1;
            total_bytes += meta.size;
        }
    }
    let mut s = state.write();
    s.file_count = file_count;
    s.dir_count = dir_count;
    s.total_bytes = total_bytes;
    s.last_connected = Some(Instant::now());
}
