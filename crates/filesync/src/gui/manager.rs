use crate::client::{Client, ClientShareStatus, SharedClientStatus};
use crate::exclusions::{ExclusionConfig, Exclusions};
use crate::gui::config::{GuiConfig, GuiShareConfig};
use crate::gui::state::{
    new_shared_state, ConnectionStatus, ShareStatusItem, SharedState, TrashItem,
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

/// How often a session that is waiting for administrator approval retries.
const APPROVAL_RETRY_DELAY: Duration = Duration::from_secs(15);

/// Whether a session error means the server is holding this client pending
/// administrator approval.
fn is_awaiting_approval_error(message: &str) -> bool {
    message.contains("awaiting_approval") || message.contains("ApprovalPending")
}

/// Map a session error to the dashboard connection status.
fn session_error_status(
    message: &str,
    client_status: &ClientShareStatus,
) -> ConnectionStatus {
    if is_awaiting_approval_error(message) {
        return ConnectionStatus::AwaitingApproval;
    }
    match client_status {
        ClientShareStatus::HardError(_) | ClientShareStatus::Offline(_) => {
            ConnectionStatus::Error(client_status.label().to_string())
        }
        ClientShareStatus::Revoked => ConnectionStatus::Error("Revoked".into()),
        _ => ConnectionStatus::Error(message.to_string()),
    }
}

pub struct SyncManager {
    pub state: SharedState,
    /// Per-share GUI states keyed by share name. The primary (first
    /// configured) share normally shares `state`, unless a seeded state
    /// was supplied when restarting.
    share_states: Arc<parking_lot::RwLock<HashMap<String, SharedState>>>,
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
            share_states: Arc::new(parking_lot::RwLock::new(HashMap::new())),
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
        self.start_with_config_root_and_states(cfg, config_root, HashMap::new());
    }

    /// Like `start_with_config_root`, but reuses any existing per-share states
    /// keyed by share name (e.g. across a config apply/restart) so cumulative
    /// stats and logs survive. The first configured share falls back to
    /// `self.state`; other shares get fresh isolated states.
    pub fn start_with_config_root_and_states(
        &self,
        cfg: GuiConfig,
        config_root: PathBuf,
        existing: HashMap<String, SharedState>,
    ) {
        let exclusions = Arc::new(Exclusions::compile(&ExclusionConfig {
            exclude_patterns: cfg.exclude_patterns.clone(),
            exclude_regex: cfg.exclude_regex.clone(),
        }));
        let identity_dir: PathBuf = config_root.join("filesync");
        let mut order = Vec::new();
        let mut share_states = HashMap::new();
        for (idx, share) in cfg.shares.clone().into_iter().enumerate() {
            let share_state = if let Some(seeded) = existing.get(&share.name) {
                seeded.clone()
            } else if idx == 0 {
                self.state.clone()
            } else {
                new_shared_state()
            };
            let engine = match self.build_engine(&share, exclusions.clone()) {
                Ok(e) => e,
                Err(e) => {
                    share_state
                        .write()
                        .log_event(format!("Share '{}' failed to start: {e}", share.name));
                    continue;
                }
            };
            let client = Arc::new(Client::new_standalone(
                engine.clone(),
                share.server_addr.clone(),
                identity_dir.clone(),
                Some(share_state.clone()),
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
                let mut st = share_state.write();
                st.status = ConnectionStatus::Disconnected;
            }
            share_states.insert(share.name.clone(), share_state.clone());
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

            let state = share_state.clone();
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
        *self.share_states.write() = share_states;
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

    /// Apply new exclusion rules live to every configured share engine.
    /// Safe to call with zero engines (no-op) and while session threads run.
    pub fn update_exclusions(&self, exclude_patterns: &[String], exclude_regex: &[String]) {
        let engines: Vec<Arc<SyncEngine>> = self.engines.read().values().cloned().collect();
        if engines.is_empty() {
            return;
        }
        let exclusions = Arc::new(Exclusions::compile(&ExclusionConfig {
            exclude_patterns: exclude_patterns.to_vec(),
            exclude_regex: exclude_regex.to_vec(),
        }));
        for engine in &engines {
            engine.set_exclusions(exclusions.clone());
        }
        log::debug!(
            "gui: applied exclusions update ({} pattern(s), {} regex(es)) to {} share engine(s)",
            exclude_patterns.len(),
            exclude_regex.len(),
            engines.len()
        );

        // Make active sessions reconnect immediately so the updated exclusion
        // rules are picked up with a fresh manifest exchange. Clone handles
        // before locking/touching clients to avoid lock-order deadlocks.
        let clients: Vec<Arc<Client>> = self.clients.read().values().cloned().collect();
        let retry_flags: Vec<Arc<AtomicBool>> = self
            .retry_flags
            .read()
            .values()
            .cloned()
            .collect();
        for flag in &retry_flags {
            flag.store(true, Ordering::SeqCst);
        }
        for client in &clients {
            client.retry();
        }
    }

    pub fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        for client in self.clients.read().values() {
            client.shutdown();
        }
    }

    /// Stop all share session threads and wait for them to exit. Safe to call
    /// before reusing the old per-share states on a fresh manager.
    pub fn stop_and_join(&self) {
        self.stop();
        let handles: Vec<_> = {
            let mut threads = self.threads.lock();
            threads.drain(..).collect()
        };
        for handle in handles {
            let _ = handle.join();
        }
    }

    /// Current GUI state for a named share, if it has been started.
    pub fn state_for(&self, name: &str) -> Option<SharedState> {
        self.share_states.read().get(name).cloned()
    }

    /// Snapshot of the per-share GUI states keyed by share name.
    pub fn share_states(&self) -> HashMap<String, SharedState> {
        self.share_states.read().clone()
    }

    /// All distinct GUI states (primary plus every per-share state).
    fn all_states(&self) -> Vec<SharedState> {
        let mut out = vec![self.state.clone()];
        for st in self.share_states.read().values() {
            if !out.iter().any(|s| Arc::ptr_eq(s, st)) {
                out.push(st.clone());
            }
        }
        out
    }

    fn state_for_or_primary(&self, name: &str) -> SharedState {
        self.state_for(name).unwrap_or_else(|| self.state.clone())
    }

    fn primary_share_name(&self) -> Option<String> {
        self.order.read().first().cloned()
    }

    pub fn pause(&self) {
        self.paused.store(true, Ordering::SeqCst);
        for state in self.all_states() {
            let mut s = state.write();
            s.status = ConnectionStatus::Paused;
            s.log_event("Sync paused by user.");
        }
    }

    pub fn resume(&self) {
        self.paused.store(false, Ordering::SeqCst);
        for state in self.all_states() {
            state.write().log_event("Sync resumed.");
        }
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
        let target = self.state_for_or_primary(name);
        target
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
        let target = self.state_for_or_primary(name);
        target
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
        let targets = self.all_states();
        for state in targets {
            state.write().shares = items.clone();
        }
    }

    /// Poll the primary engine's trash list and publish it to the snapshot.
    pub fn refresh_trash(&self) {
        if let Some(name) = self.primary_share_name() {
            self.refresh_trash_for(&name);
        }
    }

    /// Poll a named share's trash list and publish it to that share's state.
    pub fn refresh_trash_for(&self, name: &str) {
        let Some(engine) = self.engine_for(name) else {
            return;
        };
        let items: Vec<TrashItem> = engine
            .list_trash()
            .iter()
            .map(trash_item_from)
            .collect();
        let state = self.state_for_or_primary(name);
        state.write().trash = items;
    }

    pub fn restore_trash_entry(
        &self,
        id: &str,
        dest: Option<&Path>,
    ) -> Result<PathBuf, String> {
        let name = self
            .primary_share_name()
            .ok_or_else(|| "Sync engine is not ready yet.".to_string())?;
        self.restore_trash_entry_for(&name, id, dest)
    }

    pub fn restore_trash_entry_for(
        &self,
        name: &str,
        id: &str,
        dest: Option<&Path>,
    ) -> Result<PathBuf, String> {
        let engine = self
            .engine_for(name)
            .ok_or_else(|| "Sync engine is not ready yet.".to_string())?;
        let dest_rel = engine.restore_trash_entry_with_dest(id, dest)?;
        {
            let state = self.state_for_or_primary(name);
            let mut s = state.write();
            s.log_event(format!("Trash entry restored to {dest_rel:?}"));
        }
        self.refresh_trash_for(name);
        Ok(dest_rel)
    }

    pub fn purge_trash_entry(&self, id: &str) -> Result<(), String> {
        let name = self
            .primary_share_name()
            .ok_or_else(|| "Sync engine is not ready yet.".to_string())?;
        self.purge_trash_entry_for(&name, id)
    }

    pub fn purge_trash_entry_for(&self, name: &str, id: &str) -> Result<(), String> {
        let engine = self
            .engine_for(name)
            .ok_or_else(|| "Sync engine is not ready yet.".to_string())?;
        engine.purge_trash_entry(id)?;
        {
            let state = self.state_for_or_primary(name);
            let mut s = state.write();
            s.log_event(format!("Trash entry {id} deleted forever."));
        }
        self.refresh_trash_for(name);
        Ok(())
    }

    pub fn empty_trash(&self) -> usize {
        match self.primary_share_name() {
            Some(name) => self.empty_trash_for(&name),
            None => 0,
        }
    }

    pub fn empty_trash_for(&self, name: &str) -> usize {
        let count = self.engine_for(name).map(|e| e.empty_trash()).unwrap_or(0);
        if count > 0 {
            let state = self.state_for_or_primary(name);
            state
                .write()
                .log_event(format!("Trash emptied ({count} item(s))."));
        }
        self.refresh_trash_for(name);
        count
    }

    pub fn purge_expired_trash(&self) -> usize {
        match self.primary_share_name() {
            Some(name) => self.purge_expired_trash_for(&name),
            None => 0,
        }
    }

    pub fn purge_expired_trash_for(&self, name: &str) -> usize {
        let count = self
            .engine_for(name)
            .map(|e| e.purge_expired_trash())
            .unwrap_or(0);
        if count > 0 {
            let state = self.state_for_or_primary(name);
            state
                .write()
                .log_event(format!("Purged {count} expired trash item(s)."));
        }
        self.refresh_trash_for(name);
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
                if retry.load(Ordering::SeqCst) {
                    // Retry/Adopt/exclusions update deliberately interrupted
                    // this session: skip transient error state/logging and let
                    // the wait loop break immediately to reconnect.
                    log::debug!(
                        "[{}] Session interrupted for retry — reconnecting.",
                        share.name
                    );
                } else {
                    let msg = e.to_string();
                    let awaiting_approval = is_awaiting_approval_error(msg.as_str());
                    if is_heartbeat_timeout(&e) {
                        state
                            .write()
                            .log_event(format!("[{}] Heartbeat timeout — reconnecting immediately.", share.name));
                        skip_wait = true;
                    }
                    if awaiting_approval {
                        wait = APPROVAL_RETRY_DELAY;
                    } else if msg.contains("unknown_cached_id") {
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
                    s.status = session_error_status(msg.as_str(), &status.status);
                    if awaiting_approval {
                        s.log_event(format!(
                            "[{}] Awaiting administrator approval — retrying in {} s.",
                            share.name,
                            APPROVAL_RETRY_DELAY.as_secs()
                        ));
                    } else {
                        s.log_event(format!("[{}] Connection error: {msg}", share.name));
                    }
                }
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

#[cfg(test)]
#[path = "../../tests/unit/unit_test_gui_manager.rs"]
mod tests;
