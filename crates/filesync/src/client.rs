use crate::action_journal::{JournalEntry, JournalOp};
use crate::bundler;
use crate::cert_fingerprint;
use crate::common::{self, LargeFileEndOutcome, PendingChanges};
use crate::gui::state::ConnectionStatus;
use crate::gui::state::{ConflictKind, SharedState};
use crate::known_hosts::KnownServers;
use crate::ledger::{DeletionLedger, TombstoneOrigin};
use crate::manifest;
use crate::policy::PathPolicy;
use crate::protocol::*;
use crate::quarantine;
use crate::sync_engine::{ConflictInfo, ScanTripwireReport, SyncEngine};
use crate::timestamp_id;
use crate::transport::{
    is_heartbeat_timeout, Connection, HANDSHAKE_TIMEOUT_SECS, HEARTBEAT_POLL_SECS,
};
use crate::tripwire::{self, HoldOrigin};

use bytehive_core::shares::Role;
use bytehive_core::MessageBus;
use crossbeam_channel::{bounded, Receiver, RecvTimeoutError, Sender};
use log::{debug, error, info, warn};
use parking_lot::{Condvar, Mutex};

use std::collections::HashMap;
use std::io;
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

/// High-level per-share client state surfaced to the GUI / app status API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientShareStatus {
    Connecting,
    Online,
    Offline(String),
    /// Local marker missing/mismatched: requires explicit Adopt.
    NeedsAdopt,
    /// Access revoked or zero-share: stopped, slow ShareList poll + Retry.
    Revoked,
    /// Unknown cached share id: hard error, no automatic re-bind.
    HardError(String),
    /// Connected and syncing, but at least one region is read-only.
    ReadOnly,
    /// Previously visible prefixes were narrowed away.
    Detached,
    /// Read-only paths have local-only files kept untouched (never uploaded).
    LocalOnly,
    /// Tripwire hold waiting for an admin decision (client cannot resolve).
    WaitingAdmin { hold_id: String, count: u64 },
}

impl ClientShareStatus {
    pub fn label(&self) -> &'static str {
        match self {
            ClientShareStatus::Connecting => "Connecting…",
            ClientShareStatus::Online => "Connected",
            ClientShareStatus::Offline(_) => "Offline",
            ClientShareStatus::NeedsAdopt => "Offline — needs Adopt",
            ClientShareStatus::Revoked => "Revoked",
            ClientShareStatus::HardError(_) => "Error",
            ClientShareStatus::ReadOnly => "Read-only",
            ClientShareStatus::Detached => "Detached",
            ClientShareStatus::LocalOnly => "Local-only files",
            ClientShareStatus::WaitingAdmin { .. } => "Waiting for admin",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ClientStatusInfo {
    pub status: ClientShareStatus,
    pub local_only: Vec<PathBuf>,
    pub permission_denied: Vec<PathBuf>,
    pub held_paths: Vec<PathBuf>,
    pub detached: bool,
    pub read_only: bool,
    pub last_error: Option<String>,
}

impl Default for ClientStatusInfo {
    fn default() -> Self {
        Self {
            status: ClientShareStatus::Connecting,
            local_only: Vec::new(),
            permission_denied: Vec::new(),
            held_paths: Vec::new(),
            detached: false,
            read_only: false,
            last_error: None,
        }
    }
}

pub type SharedClientStatus = Arc<parking_lot::RwLock<ClientStatusInfo>>;

/// Run-loop intervals (configurable in tests).
#[derive(Debug, Clone)]
pub struct RunTiming {
    pub offline_backoff: Duration,
    pub revoked_poll: Duration,
    pub hold_backoff: Duration,
    pub adopt_poll: Duration,
}

impl Default for RunTiming {
    fn default() -> Self {
        Self {
            offline_backoff: Duration::from_secs(30),
            revoked_poll: Duration::from_secs(10),
            hold_backoff: Duration::from_secs(10),
            adopt_poll: Duration::from_secs(30),
        }
    }
}

/// A client-side tripwire hold (client-rescan origin).
#[derive(Debug, Clone)]
pub struct ClientHold {
    /// Deterministic client correlation hash (`blake3(share + sorted paths)`)
    /// sent in `TripwireReport` for dedup/re-report matching.
    pub client_ref: String,
    /// Server-generated incident id learned from `TripwireReportAck`. `None`
    /// until the first accepted report/reconnect.
    pub server_hold_id: Option<String>,
    pub paths: Vec<PathBuf>,
    pub count: u64,
    /// Pre-scan manifest entries for the held paths (sent in place of the
    /// deleted paths so the server does not re-send them before resolution).
    pub old_entries: Vec<(PathBuf, FileMetadata)>,
}

impl ClientHold {
    pub fn status_hold_id(&self) -> String {
        self.server_hold_id
            .clone()
            .unwrap_or_else(|| self.client_ref.clone())
    }

    pub fn matches_server_id(&self, hold_id: &str) -> bool {
        self.server_hold_id.as_deref() == Some(hold_id) || self.client_ref == hold_id
    }
}

#[derive(Debug, Default)]
struct ClientTripwireState {
    holds: Vec<ClientHold>,
    pending_discard: HashMap<String, Vec<PathBuf>>,
    waiting_inbound_hold: Option<(String, u64)>,
}

pub type ShareIdCacheFn = Arc<dyn Fn(&str, &str) + Send + Sync>;

pub use crate::common::count_manifest;

pub struct Client {
    engine: Arc<SyncEngine>,
    server_addr: String,
    bus: Option<Arc<MessageBus>>,
    stopped: Arc<AtomicBool>,
    identity_dir: PathBuf,
    tls_config: Arc<rustls::ClientConfig>,
    gui_state: Option<SharedState>,
    awaiting_approval: Arc<AtomicBool>,
    active_conn: Arc<Mutex<Option<Arc<Connection>>>>,
    /// Explicit ShareBind target; `None` falls back to the local marker id.
    bind_share: Mutex<Option<(String, Option<String>)>>,
    /// Shared client status (per share).
    status: SharedClientStatus,
    /// Explicit Adopt request (config `adopt=true` or GUI/API button).
    adopt_requested: Arc<AtomicBool>,
    /// Best-effort callback caching the server-returned share id into config.
    share_cache_cb: Mutex<Option<ShareIdCacheFn>>,
    /// Run-loop timing knobs.
    timing: Mutex<RunTiming>,
    /// Wake signal for Retry/Adopt/stop during backoff waits.
    wake: Arc<(Mutex<bool>, Condvar)>,
    /// Whether a policy has ever been applied in this client (for narrowing).
    policy_seen: AtomicBool,
    /// Client-side tripwire state shared with recv/send loops.
    tripwire: Arc<Mutex<ClientTripwireState>>,
}

struct ActiveConnGuard<'a> {
    slot: &'a Mutex<Option<Arc<Connection>>>,
}

impl<'a> Drop for ActiveConnGuard<'a> {
    fn drop(&mut self) {
        self.slot.lock().take();
    }
}

impl Client {
    pub fn new(root: std::path::PathBuf, server_addr: String) -> Self {
        let identity_dir = dirs::config_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("bytehive")
            .join("filesync");
        Self::new_in(root, server_addr, identity_dir)
    }

    /// Like [`Client::new`], but with an explicit identity/config directory
    /// instead of the process-wide `dirs::config_dir()/bytehive/filesync`.
    pub fn new_in(
        root: std::path::PathBuf,
        server_addr: String,
        identity_dir: PathBuf,
    ) -> Self {
        use crate::exclusions::{ExclusionConfig, Exclusions};
        let tls_config = crate::app::build_client_tls_config(&identity_dir).unwrap_or_else(|e| {
            log::warn!("filesync: TLS config failed ({e}), falling back to ephemeral cert");
            crate::app::build_ephemeral_client_tls_config()
        });
        let node_id = format!("cli-{:x}", timestamp_id());
        let exclusions = Arc::new(Exclusions::compile(&ExclusionConfig::default()));
        Self {
            engine: Arc::new(SyncEngine::new(root, node_id, exclusions)),
            server_addr,
            bus: None,
            stopped: Arc::new(AtomicBool::new(false)),
            identity_dir,
            tls_config,
            gui_state: None,
            awaiting_approval: Arc::new(AtomicBool::new(false)),
            active_conn: Arc::new(Mutex::new(None)),
            bind_share: Mutex::new(None),
            status: Arc::new(parking_lot::RwLock::new(ClientStatusInfo::default())),
            adopt_requested: Arc::new(AtomicBool::new(false)),
            share_cache_cb: Mutex::new(None),
            timing: Mutex::new(RunTiming::default()),
            wake: Arc::new((Mutex::new(false), Condvar::new())),
            policy_seen: AtomicBool::new(false),
            tripwire: Arc::new(Mutex::new(ClientTripwireState::default())),
        }
    }

    pub fn new_with_engine(
        engine: Arc<SyncEngine>,
        server_addr: String,
        bus: Arc<MessageBus>,
        identity_dir: PathBuf,
        tls_config: Arc<rustls::ClientConfig>,
    ) -> Self {
        debug!(
            "filesync client: new_with_engine (node={} server={} identity_dir={:?})",
            engine.node_id(),
            server_addr,
            identity_dir,
        );
        Self {
            engine,
            server_addr,
            bus: Some(bus),
            stopped: Arc::new(AtomicBool::new(false)),
            identity_dir,
            tls_config,
            gui_state: None,
            awaiting_approval: Arc::new(AtomicBool::new(false)),
            active_conn: Arc::new(Mutex::new(None)),
            bind_share: Mutex::new(None),
            status: Arc::new(parking_lot::RwLock::new(ClientStatusInfo::default())),
            adopt_requested: Arc::new(AtomicBool::new(false)),
            share_cache_cb: Mutex::new(None),
            timing: Mutex::new(RunTiming::default()),
            wake: Arc::new((Mutex::new(false), Condvar::new())),
            policy_seen: AtomicBool::new(false),
            tripwire: Arc::new(Mutex::new(ClientTripwireState::default())),
        }
    }

    pub fn new_standalone(
        engine: Arc<SyncEngine>,
        server_addr: String,
        identity_dir: PathBuf,
        gui_state: Option<SharedState>,
    ) -> Self {
        let tls_config = crate::app::build_client_tls_config(&identity_dir).unwrap_or_else(|e| {
            log::warn!("filesync: TLS config failed ({e}), falling back to ephemeral cert");
            crate::app::build_ephemeral_client_tls_config()
        });
        debug!(
            "filesync client: new_standalone (node={} server={} identity_dir={:?} gui={})",
            engine.node_id(),
            server_addr,
            identity_dir,
            gui_state.is_some()
        );
        Self {
            engine,
            server_addr,
            bus: None,
            stopped: Arc::new(AtomicBool::new(false)),
            identity_dir,
            tls_config,
            gui_state,
            awaiting_approval: Arc::new(AtomicBool::new(false)),
            active_conn: Arc::new(Mutex::new(None)),
            bind_share: Mutex::new(None),
            status: Arc::new(parking_lot::RwLock::new(ClientStatusInfo::default())),
            adopt_requested: Arc::new(AtomicBool::new(false)),
            share_cache_cb: Mutex::new(None),
            timing: Mutex::new(RunTiming::default()),
            wake: Arc::new((Mutex::new(false), Condvar::new())),
            policy_seen: AtomicBool::new(false),
            tripwire: Arc::new(Mutex::new(ClientTripwireState::default())),
        }
    }

    pub fn engine(&self) -> &Arc<SyncEngine> {
        &self.engine
    }

    /// Set the explicit `ShareBind` target for this client. When unset the
    /// client falls back to `<local>/.bh_filesync/share-id` (if present).
    pub fn set_share_binding(&self, share_name: impl Into<String>, share_id: Option<String>) {
        *self.bind_share.lock() = Some((share_name.into(), share_id));
    }

    pub fn share_binding(&self) -> Option<(String, Option<String>)> {
        self.bind_share.lock().clone()
    }

    /// Request explicit Adopt for the local folder on the next bind.
    pub fn request_adopt(&self) {
        self.adopt_requested.store(true, Ordering::SeqCst);
        self.signal_retry();
    }

    pub fn adopt_requested(&self) -> bool {
        self.adopt_requested.load(Ordering::SeqCst)
    }

    /// Set config `adopt=true` before `run()`/`session()`.
    pub fn set_adopt_requested(&self, v: bool) {
        self.adopt_requested.store(v, Ordering::SeqCst);
    }

    pub fn set_share_cache_callback(&self, cb: ShareIdCacheFn) {
        *self.share_cache_cb.lock() = Some(cb);
    }

    pub fn set_timing(&self, timing: RunTiming) {
        *self.timing.lock() = timing;
    }

    pub fn timing(&self) -> RunTiming {
        self.timing.lock().clone()
    }

    pub fn status(&self) -> ClientStatusInfo {
        self.status.read().clone()
    }

    pub fn status_handle(&self) -> SharedClientStatus {
        Arc::clone(&self.status)
    }

    pub fn set_status(&self, status: ClientShareStatus) {
        let mut s = self.status.write();
        s.status = status;
    }

    pub fn signal_retry(&self) {
        let (lock, cv) = &*self.wake;
        *lock.lock() = true;
        cv.notify_all();
    }

    /// Retry button / API: re-arm the run loop (also from Revoked/Offline).
    pub fn retry(&self) {
        self.signal_retry();
        self.force_disconnect();
    }

    pub fn shutdown(&self) {
        debug!("filesync client: shutdown requested");
        self.stopped.store(true, Ordering::SeqCst);
        let (lock, cv) = &*self.wake;
        *lock.lock() = true;
        cv.notify_all();
        self.force_disconnect();
    }

    /// Force-close the active connection without marking the client stopped,
    /// so the `run()` loop can reconnect immediately (used on resume).
    pub fn force_disconnect(&self) {
        if let Some(conn) = self.active_conn.lock().clone() {
            debug!("filesync client: forcing active connection closed");
            conn.shutdown();
        }
    }

    pub fn is_awaiting_approval(&self) -> bool {
        self.awaiting_approval.load(Ordering::SeqCst)
    }

    pub fn run(&self) {
        const APPROVAL_POLL_SECS: u64 = 30;
        let mut backoff = Duration::from_secs(1);

        loop {
            if self.stopped.load(Ordering::SeqCst) {
                debug!("filesync: run loop: stop flag set, exiting");
                break;
            }
            if !matches!(
                self.status().status,
                ClientShareStatus::Revoked | ClientShareStatus::HardError(_)
            ) {
                self.set_status(ClientShareStatus::Connecting);
            }
            info!("filesync: connecting to {} …", self.server_addr);
            // Heartbeat fast-path: a heartbeat timeout means the peer is
            // (probably) gone or we just resumed from suspend — the wall-clock
            // gap already proved liveness is lost, so reconnect immediately
            // instead of waiting out the backoff.
            let mut skip_backoff = false;
            let mut wait_forever = false;
            let mut wait: Option<Duration> = None;
            match self.session() {
                Ok(()) => {
                    info!("filesync: session ended cleanly");
                    self.awaiting_approval.store(false, Ordering::SeqCst);
                    backoff = Duration::from_secs(1);
                    wait = Some(backoff);
                    debug!("filesync: backoff reset to 1 s after clean session");
                }
                Err(e) => {
                    if self.stopped.load(Ordering::SeqCst) {
                        debug!("filesync: session error during shutdown (expected): {e}");
                        break;
                    }
                    let msg = e.to_string();
                    let timing = self.timing();
                    if msg.contains("awaiting_approval") {
                        info!(
                            "filesync: awaiting admin approval — will retry in {APPROVAL_POLL_SECS} s"
                        );
                        wait = Some(Duration::from_secs(APPROVAL_POLL_SECS));
                    } else if msg.contains("resync_required") {
                        error!("filesync: {msg}");
                        info!(
                            "filesync: resync requires admin approval — retrying in 300 s"
                        );
                        wait = Some(Duration::from_secs(300));
                    } else if msg.contains("client_rejected") {
                        error!(
                            "filesync: this client has been rejected by the server administrator"
                        );
                        wait = Some(Duration::from_secs(300));
                    } else if msg.contains("unknown_cached_id") {
                        // Hard error state: never auto-rebind. Wait for an
                        // explicit Retry / config change / stop.
                        error!("filesync: {msg}");
                        wait_forever = true;
                    } else if msg.contains("needs_adopt") {
                        self.set_status(ClientShareStatus::NeedsAdopt);
                        info!(
                            "filesync: local share needs explicit Adopt — retrying in {} s …",
                            timing.adopt_poll.as_secs()
                        );
                        wait = Some(timing.adopt_poll);
                    } else if msg.contains("share_offline") {
                        self.set_status(ClientShareStatus::Offline(msg.clone()));
                        info!(
                            "filesync: share offline — retrying in {} s …",
                            timing.offline_backoff.as_secs()
                        );
                        wait = Some(timing.offline_backoff);
                    } else if msg.contains("access_revoked") || msg.contains("bind_forbidden") {
                        self.set_status(ClientShareStatus::Revoked);
                        while !self.stopped.load(Ordering::SeqCst)
                            && matches!(self.status().status, ClientShareStatus::Revoked)
                        {
                            // Slow ShareList poll; wakes immediately on Retry.
                            if self.wait_wake(Some(timing.revoked_poll)) {
                                break;
                            }
                            if self.stopped.load(Ordering::SeqCst) {
                                break;
                            }
                            match self.fetch_share_list() {
                                Ok(shares) => {
                                    if self.share_list_visible(&shares) {
                                        info!("filesync: share visible again in ShareList — re-arming");
                                        self.set_status(ClientShareStatus::Connecting);
                                        break;
                                    }
                                }
                                Err(e) => {
                                    debug!("filesync: revoked ShareList poll failed: {e}");
                                }
                            }
                        }
                        backoff = Duration::from_secs(1);
                        continue;
                    } else if msg.contains("tripwire_hold") {
                        info!(
                            "filesync: tripwire hold active — backing off {} s before re-sending",
                            timing.hold_backoff.as_secs()
                        );
                        wait = Some(timing.hold_backoff);
                    } else if is_heartbeat_timeout(&e) {
                        info!("filesync: heartbeat timeout — reconnecting immediately");
                        backoff = Duration::from_secs(1);
                        skip_backoff = true;
                    } else {
                        error!("filesync: session error: {e}");
                        debug!("filesync: session error kind={:?}", e.kind());
                        wait = Some(backoff);
                    }
                }
            }
            if self.stopped.load(Ordering::SeqCst) {
                debug!("filesync: run loop: stop flag set after session, exiting");
                break;
            }
            if skip_backoff {
                continue;
            }
            if wait_forever {
                info!("filesync: hard error — waiting for explicit Retry / rebind");
                let retried = self.wait_wake(None);
                if self.stopped.load(Ordering::SeqCst) {
                    break;
                }
                if retried {
                    backoff = Duration::from_secs(1);
                    continue;
                }
                continue;
            }
            let dur = wait.unwrap_or(backoff);
            info!("filesync: reconnecting in {} s …", dur.as_secs());
            debug!(
                "filesync: backoff={} ms before next connection attempt",
                dur.as_millis()
            );
            let retried = self.wait_wake(Some(dur));
            if self.stopped.load(Ordering::SeqCst) {
                debug!("filesync: stop flag set during backoff sleep, exiting run loop");
                return;
            }
            if retried {
                backoff = Duration::from_secs(1);
                continue;
            }
            if !self.awaiting_approval.load(Ordering::SeqCst) {
                // Fixed intervals for offline/adopt/hold states; only normal
                // errors grow the backoff.
                if dur == backoff {
                    backoff = (backoff * 2).min(Duration::from_secs(60));
                    debug!("filesync: next backoff will be {} s", backoff.as_secs());
                }
            }
        }
    }

    /// Wait for `dur` (or indefinitely when `None`) while remaining responsive
    /// to Retry/Adopt/stop. Returns true when woken by retry/adopt.
    fn wait_wake(&self, dur: Option<Duration>) -> bool {
        let (lock, cv) = &*self.wake;
        let mut armed = lock.lock();
        if *armed {
            *armed = false;
            return true;
        }
        let deadline = dur.map(|d| Instant::now() + d);
        loop {
            if self.stopped.load(Ordering::SeqCst) {
                return false;
            }
            if let Some(dl) = deadline {
                let now = Instant::now();
                if now >= dl {
                    return false;
                }
                let left = (dl - now).min(Duration::from_millis(100));
                cv.wait_for(&mut armed, left);
            } else {
                cv.wait_for(&mut armed, Duration::from_millis(100));
            }
            if *armed {
                *armed = false;
                return true;
            }
        }
    }

    fn share_list_visible(&self, shares: &[ShareListItem]) -> bool {
        let binding = self.resolve_bind_target();
        let (name, id) = binding;
        if let Some(id) = id.as_deref() {
            return shares.iter().any(|s| s.id == id);
        }
        if !name.is_empty() {
            return shares.iter().any(|s| s.name == name);
        }
        !shares.is_empty()
    }

    fn resolve_bind_target(&self) -> (String, Option<String>) {
        match self.bind_share.lock().clone() {
            Some(b) => b,
            None => match bytehive_core::safefs::read_marker(self.engine.root()) {
                Ok(Some(marker)) => (String::new(), Some(marker.share_id)),
                _ => (String::new(), None),
            },
        }
    }

    /// Fetch the server's visible ShareList over a one-shot TLS connection.
    pub fn fetch_share_list(&self) -> io::Result<Vec<ShareListItem>> {
        fetch_share_list(
            &self.server_addr,
            &self.identity_dir,
            Arc::clone(&self.tls_config),
            self.engine.node_id(),
        )
    }

    /// Apply an `AccessChanged` region update immediately (used by tests and
    /// embedders). Returns `(newly_writable_paths, lost_prefixes)`.
    pub fn apply_access_changed(
        &self,
        regions: Vec<(String, Role)>,
    ) -> (Vec<PathBuf>, Vec<String>) {
        self.update_policy(regions, true)
    }

    /// Apply `ShareBound` / `AccessChanged` regions to the engine policy.
    /// Narrowing forgets local metadata (manifest cache/ledger/journal) with
    /// no tombstones and never deletes local files; re-grants journal
    /// newly-editor paths so local-only files become eligible (LWW via action_ms).
    fn update_policy(
        &self,
        regions: Vec<(String, Role)>,
        live: bool,
    ) -> (Vec<PathBuf>, Vec<String>) {
        let mut new_policy = PathPolicy::from_regions(regions);
        let mut newly_writable: Vec<PathBuf> = Vec::new();
        let mut lost_prefixes: Vec<String> = Vec::new();
        if self.policy_seen.swap(true, Ordering::SeqCst) {
            let old_policy = self.engine.policy();
            let mut candidates: Vec<PathBuf> = self
                .engine
                .get_manifest()
                .files
                .keys()
                .cloned()
                .collect();
            let snap = self.engine.ledger_snapshot();
            candidates.extend(snap.iter().map(|(p, _)| p.clone()));
            candidates.extend(snap.alive_iter().map(|(p, _)| p.clone()));
            for e in self.engine.journal().snapshot() {
                candidates.push(e.path.clone());
                if let JournalOp::Rename { to } = e.op {
                    candidates.push(to);
                }
            }
            let narrowed =
                PathPolicy::narrowed_paths(&old_policy, &new_policy, candidates.iter());
            if !narrowed.is_empty() {
                self.engine.forget_paths(&narrowed);
                info!(
                    "filesync: access narrowed — forgot {} local metadata path(s), locals kept",
                    narrowed.len()
                );
            }
            for (prefix, old_role) in old_policy.regions() {
                if old_role.can_read() && new_policy.role_of_prefix(prefix) == Role::None {
                    lost_prefixes.push(prefix.clone());
                    new_policy.mark_detached(prefix);
                }
            }
            let manifest = self.engine.get_manifest();
            for (p, meta) in manifest.files.iter() {
                if !meta.is_dir
                    && !old_policy.can_write(p)
                    && new_policy.can_write(p)
                    && !self.engine.is_path_held(p)
                {
                    newly_writable.push(p.clone());
                }
            }
            for p in local_disk_files(self.engine.root()) {
                if !old_policy.can_write(&p)
                    && new_policy.can_write(&p)
                    && !self.engine.is_path_held(&p)
                {
                    newly_writable.push(p);
                }
            }
            newly_writable.sort();
            newly_writable.dedup();
        }
        self.engine.set_policy(new_policy.clone());
        if live && !newly_writable.is_empty() {
            let now = crate::ledger::now_ms();
            for p in &newly_writable {
                self.engine.stage_live_action(p, now);
                let base = self.engine.current_base_hash(p);
                if let Err(e) = self.engine.journal().upsert(p.clone(), now, base) {
                    warn!("filesync: journal re-granted path {p:?}: {e}");
                }
            }
        }
        let mut st = self.status.write();
        st.read_only = !new_policy.is_full();
        st.detached = st.detached || !lost_prefixes.is_empty();
        if !matches!(
            st.status,
            ClientShareStatus::WaitingAdmin { .. }
                | ClientShareStatus::Revoked
                | ClientShareStatus::HardError(_)
                | ClientShareStatus::NeedsAdopt
                | ClientShareStatus::Offline(_)
        ) {
            st.status = if st.detached {
                ClientShareStatus::Detached
            } else if !st.local_only.is_empty() {
                ClientShareStatus::LocalOnly
            } else if !new_policy.is_full() {
                ClientShareStatus::ReadOnly
            } else {
                ClientShareStatus::Online
            };
        }
        (newly_writable, lost_prefixes)
    }

    fn handle_permission_denied(&self, reason: &str, paths: &[PathBuf]) {
        if paths.is_empty() {
            return;
        }
        // Ack/drop the denied journal entries/ledger tombstones; never retry-loop.
        let _ = self.engine.journal().forget_paths(paths);
        self.engine.forget_ledger_paths(paths);
        {
            let mut s = self.status.write();
            s.permission_denied.extend(paths.iter().cloned());
            s.permission_denied.sort();
            s.permission_denied.dedup();
        }
        warn!(
            "filesync: server denied {} path(s): {reason}",
            paths.len()
        );
        if let Some(ref gs) = self.gui_state {
            gs.write()
                .log_event(format!("Permission denied for {} path(s): {reason}", paths.len()));
        }
        if let Some(ref bus) = self.bus {
            bus.publish(
                "filesync",
                "filesync.permission_denied",
                serde_json::json!({
                    "reason": reason,
                    "paths": paths,
                }),
            );
        }
    }

    /// Detect a client-rescan tripwire hold from a finished scan report.
    pub fn record_client_rescan_hold(
        &self,
        share_id: &str,
        report: &ScanTripwireReport,
    ) -> Option<ClientHold> {
        if !tripwire::trips(
            HoldOrigin::ClientRescan,
            report.pre_manifest_entries,
            report.deleted_paths.len() as u64,
        ) {
            return None;
        }
        let mut paths = report.deleted_paths.clone();
        paths.sort();
        paths.dedup();
        let client_ref = tripwire::client_ref(share_id, &paths);
        let mut entries: Vec<(PathBuf, Option<String>, Option<u64>)> = report
            .removed_entries
            .iter()
            .map(|(p, m)| (p.clone(), Some(crate::hex(&m.hash)), Some(m.modified_ms)))
            .collect();
        for p in &paths {
            if !entries.iter().any(|(ep, _, _)| ep == p) {
                entries.push((p.clone(), None, None));
            }
        }
        self.engine.record_deletes_batch(
            &entries,
            crate::ledger::now_ms(),
            self.engine.node_id(),
            TombstoneOrigin::Held,
        );
        let mut hold = ClientHold {
            client_ref: client_ref.clone(),
            server_hold_id: None,
            paths: paths.clone(),
            count: paths.len() as u64,
            old_entries: report.removed_entries.clone(),
        };
        {
            let mut t = self.tripwire.lock();
            // Replace any previous hold with the same client_ref, else push.
            if let Some(existing) = t.holds.iter_mut().find(|h| h.client_ref == client_ref) {
                let prev_server = existing.server_hold_id.clone();
                *existing = hold.clone();
                existing.server_hold_id = prev_server;
                hold = existing.clone();
            } else {
                t.holds.push(hold.clone());
            }
        }
        let status_hold_id = hold.status_hold_id();
        {
            let mut s = self.status.write();
            s.held_paths.extend(paths.iter().cloned());
            s.held_paths.sort();
            s.held_paths.dedup();
            s.status = ClientShareStatus::WaitingAdmin {
                hold_id: status_hold_id.clone(),
                count: hold.count,
            };
        }
        info!(
            "filesync: client-rescan tripwire held {} delete(s) on share {share_id} (client_ref {client_ref}) — waiting for admin",
            hold.count
        );
        Some(hold)
    }

    /// Reconstruct client-rescan holds from persisted `Held` tombstones
    /// (reconnect / restart re-detection).
    fn reconstruct_client_holds(&self, share_id: &str) {
        let infos = self.engine.held_tombstone_infos();
        if infos.is_empty() {
            return;
        }
        let mut paths: Vec<PathBuf> = infos.iter().map(|(p, _, _)| p.clone()).collect();
        paths.sort();
        paths.dedup();
        let client_ref = tripwire::client_ref(share_id, &paths);
        let mut state = self.tripwire.lock();
        if state.holds.iter().any(|h| h.client_ref == client_ref) {
            return;
        }
        let old_entries: Vec<(PathBuf, FileMetadata)> = infos
            .iter()
            .map(|(p, prev_hash, prev_mtime)| {
                let mut hash = [0u8; 32];
                if let Some(h) = prev_hash {
                    if h.len() == 64 {
                        let mut ok = true;
                        for i in 0..32 {
                            match u8::from_str_radix(&h[i * 2..i * 2 + 2], 16) {
                                Ok(b) => hash[i] = b,
                                Err(_) => {
                                    ok = false;
                                    break;
                                }
                            }
                        }
                        if !ok {
                            hash = [0u8; 32];
                        }
                    }
                }
                (
                    p.clone(),
                    FileMetadata {
                        rel_path: p.clone(),
                        size: 0,
                        hash,
                        modified_ms: prev_mtime.unwrap_or(0),
                        change_sequence: 0,
                        is_dir: false,
                    },
                )
            })
            .collect();
        state.holds.push(ClientHold {
            client_ref: client_ref.clone(),
            server_hold_id: None,
            paths: paths.clone(),
            count: paths.len() as u64,
            old_entries,
        });
        drop(state);
        let mut s = self.status.write();
        s.held_paths.extend(paths);
        s.held_paths.sort();
        s.held_paths.dedup();
        s.status = ClientShareStatus::WaitingAdmin {
            hold_id: client_ref,
            count: s.held_paths.len() as u64,
        };
    }

    fn send_tripwire_reports(&self, conn: &Connection) -> io::Result<()> {
        send_hold_reports(&self.tripwire, conn).map(|_| ())
    }

    fn merge_held_entries(&self, local: &mut Manifest) {
        let state = self.tripwire.lock();
        for hold in &state.holds {
            for (path, meta) in &hold.old_entries {
                if !local.files.contains_key(path) {
                    local.files.insert(path.clone(), meta.clone());
                }
            }
        }
    }

    fn handle_server_resolved(
        &self,
        conn: &Connection,
        hold_id: &str,
        discard: bool,
        paths: Vec<PathBuf>,
        done: bool,
    ) {
        apply_server_resolved(
            &self.engine,
            &self.tripwire,
            &self.status,
            conn,
            hold_id,
            discard,
            paths,
            done,
        );
    }

    pub fn session(&self) -> io::Result<()> {
        if self.stopped.load(Ordering::SeqCst) {
            debug!("filesync session: shutdown already requested, not connecting");
            return Ok(());
        }

        self.engine.clear_in_progress();
        debug!("filesync session: cleared any in-progress large-file state");

        // Capture starts once per engine and keeps journalling while disconnected.
        self.engine.start_live_capture()?;

        debug!(
            "filesync session: opening TCP connection to {}",
            self.server_addr
        );
        let conn = open_connection(
            &self.server_addr,
            &self.identity_dir,
            Arc::clone(&self.tls_config),
        )?;
        debug!("filesync session: TLS connection ready");

        *self.active_conn.lock() = Some(conn.clone());
        let _active_conn_guard = ActiveConnGuard {
            slot: &self.active_conn,
        };

        debug!(
            "filesync session: sending Hello (node_id={} proto={})",
            self.engine.node_id(),
            PROTOCOL_VERSION
        );
        conn.send(&Message::Hello {
            node_id: self.engine.node_id().to_string(),
            protocol_version: PROTOCOL_VERSION,
            credential: None,
        })?;

        match recv_with_heartbeat(&conn)? {
            Message::Hello {
                node_id,
                protocol_version,
                ..
            } => {
                if protocol_version != PROTOCOL_VERSION {
                    let reason = format!(
                        "protocol version mismatch — client={PROTOCOL_VERSION}, server={protocol_version}"
                    );
                    error!("filesync session: {reason}");
                    let _ = conn.send(&Message::Rejected {
                        code: RejectCode::VersionMismatch,
                        reason: reason.clone(),
                    });
                    return Err(io::Error::new(io::ErrorKind::InvalidData, reason));
                }
                // Approved — clear the awaiting flag. Pre-approval limits stay
                // in force until this Hello success; now raise them before
                // ShareBind/ShareBound/LedgerExchange can race a large frame.
                self.awaiting_approval.store(false, Ordering::SeqCst);
                conn.set_default_limits();
                if let Some(ref gs) = self.gui_state {
                    let mut s = gs.write();
                    s.status = ConnectionStatus::InitialSync;
                    s.transfer_total = 0;
                    s.transfer_done = 0;
                }
                info!("filesync: server node_id={node_id}");
                debug!(
                    "filesync session: protocol version agreed: {protocol_version} with server {node_id}"
                );
            }
            Message::ApprovalPending { fingerprint } => {
                self.awaiting_approval.store(true, Ordering::SeqCst);
                if let Some(ref gs) = self.gui_state {
                    gs.write().status = ConnectionStatus::AwaitingApproval;
                }
                info!(
                    "filesync: connection pending admin approval on server \
                     (our fingerprint: {}…)",
                    &fingerprint[..16.min(fingerprint.len())]
                );
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "awaiting_approval",
                ));
            }
            Message::Rejected { code, reason } => {
                self.awaiting_approval.store(false, Ordering::SeqCst);
                if code == RejectCode::ResyncRequired {
                    let detail = format!("Resync requires admin approval: {reason}");
                    if let Some(ref gs) = self.gui_state {
                        gs.write().status = ConnectionStatus::Error(detail.clone());
                    }
                    {
                        let mut s = self.status.write();
                        s.status = ClientShareStatus::Offline(
                            "Resync requires admin approval".into(),
                        );
                        s.last_error = Some(detail.clone());
                    }
                    error!("filesync: connection rejected by server ({code}): {detail}");
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("resync_required: {detail}"),
                    ));
                }
                if let Some(ref gs) = self.gui_state {
                    gs.write().status = ConnectionStatus::Error(format!(
                        "Rejected by server ({code}): {reason}"
                    ));
                }
                error!("filesync: connection rejected by server ({code}): {reason}");
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("client_rejected: {reason}"),
                ));
            }
            other => {
                error!("filesync session: expected Hello from server, got unexpected message");
                debug!("filesync session: unexpected first message variant: {other:?}");
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "filesync: expected Hello from server",
                ));
            }
        }

        // ---- ShareBind (after Hello, before any LedgerExchange) ----
        let (share_name, cached_id) = self.resolve_bind_target();
        debug!(
            "filesync session: sending ShareBind name={share_name:?} id={cached_id:?}"
        );
        conn.send(&Message::ShareBind {
            share_name: share_name.clone(),
            share_id: cached_id.clone(),
        })?;
        let (bound_share_id, regions) = loop {
            match recv_with_heartbeat(&conn)? {
                Message::ShareBound { share_id, regions } => {
                    info!(
                        "filesync: bound to share {share_id} ({} region(s))",
                        regions.len()
                    );
                    break (share_id, regions);
                }
                Message::Rejected { code, reason } => {
                    error!("filesync: ShareBind rejected ({code}): {reason}");
                    match code {
                        RejectCode::Unknown if cached_id.is_some() => {
                            let msg = format!("unknown_cached_id: {reason}");
                            self.set_status(ClientShareStatus::HardError(msg.clone()));
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                msg,
                            ));
                        }
                        RejectCode::Offline => {
                            self.set_status(ClientShareStatus::Offline(reason.clone()));
                            return Err(io::Error::new(
                                io::ErrorKind::WouldBlock,
                                format!("share_offline: {reason}"),
                            ));
                        }
                        RejectCode::Forbidden => {
                            self.set_status(ClientShareStatus::Revoked);
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                format!("bind_forbidden: {reason}"),
                            ));
                        }
                        RejectCode::ResyncRequired => {
                            let detail = format!("Resync requires admin approval: {reason}");
                            {
                                let mut s = self.status.write();
                                s.status = ClientShareStatus::Offline(
                                    "Resync requires admin approval".into(),
                                );
                                s.last_error = Some(detail.clone());
                            }
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                format!("resync_required: {detail}"),
                            ));
                        }
                        _ => {
                            return Err(io::Error::new(
                                io::ErrorKind::PermissionDenied,
                                format!("client_rejected: {reason}"),
                            ));
                        }
                    }
                }
                other => {
                    error!("filesync session: expected ShareBound from server");
                    debug!(
                        "filesync session: unexpected message instead of ShareBound: {other:?}"
                    );
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "filesync: expected ShareBound",
                    ));
                }
            }
        };

        // Full frame limits were already raised when Hello succeeded (before
        // ShareBound/LedgerExchange), so no large post-bind frame can race the
        // pre-approval cap here.
        // First bind caches the server-returned share id into config (memory +
        // best-effort callback) whenever the configured target had no id or a
        // different one. Same-name-different-id never auto-syncs: an unknown
        // cached id already hard-errored above; here we only record the id
        // returned for this explicit bind.
        if !share_name.is_empty() {
            let mut binding = self.bind_share.lock();
            let changed = cached_id.as_deref() != Some(bound_share_id.as_str());
            *binding = Some((share_name.clone(), Some(bound_share_id.clone())));
            drop(binding);
            if changed {
                if let Some(cb) = self.share_cache_cb.lock().clone() {
                    cb(&share_name, &bound_share_id);
                }
            }
        }

        // Local marker policy: missing/mismatch/binding-other requires an
        // explicit Adopt; state=binding with the same id resumes quarantine
        // phase 2+3. Never auto-create the marker otherwise.
        let root = self.engine.root().to_path_buf();
        let marker = match bytehive_core::safefs::read_marker(&root) {
            Ok(Some(m)) if m.state == bytehive_core::safefs::MarkerState::Binding => {
                if m.share_id == bound_share_id {
                    if let Err(e) = quarantine::resume_binding(&root) {
                        warn!("filesync: resume quarantine failed: {e}");
                    }
                    match bytehive_core::safefs::read_marker(&root) {
                        Ok(m2) => m2,
                        Err(_) => None,
                    }
                    .map(|m2| m2.share_id == bound_share_id && m2.state == bytehive_core::safefs::MarkerState::Bound)
                    .unwrap_or(false)
                    .then_some(m)
                } else {
                    Some(m)
                }
            }
            Ok(m) => m,
            Err(e) => {
                debug!("filesync: local share marker unreadable: {e}");
                None
            }
        };
        let marker_ok = matches!(
            &marker,
            Some(m)
                if m.state == bytehive_core::safefs::MarkerState::Bound
                    && m.share_id == bound_share_id
        );
        if !marker_ok {
            if !self.adopt_requested.load(Ordering::SeqCst) {
                self.set_status(ClientShareStatus::NeedsAdopt);
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "needs_adopt: local marker {} for share {}",
                        if marker.is_some() { "mismatched" } else { "missing" },
                        bound_share_id
                    ),
                ));
            }
            info!(
                "filesync: explicit Adopt for {} — quarantining stale local state",
                bound_share_id
            );
            quarantine::adopt_local(&root, &bound_share_id)?;
            self.engine.reset_local_state();
            {
                let mut t = self.tripwire.lock();
                t.holds.clear();
                t.pending_discard.clear();
                t.waiting_inbound_hold = None;
            }
            {
                let mut s = self.status.write();
                s.held_paths.clear();
                s.local_only.clear();
                s.detached = false;
            }
            self.adopt_requested.store(false, Ordering::SeqCst);
        }
        // A corrupted/unreadable local ledger suspends sync until repaired;
        // each session attempt retries the load once (after marker/adopt so
        // an explicit Adopt can quarantine the stale metadata).
        if let Err(e) = self.engine.retry_ledger_load() {
            let msg = e.to_string();
            self.set_status(ClientShareStatus::Offline(msg.clone()));
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                format!("share_offline: {msg}"),
            ));
        }
        self.engine.set_expected_share_id(bound_share_id.clone());
        if matches!(
            self.status.read().status,
            ClientShareStatus::NeedsAdopt
                | ClientShareStatus::Offline(_)
                | ClientShareStatus::Connecting
        ) {
            self.set_status(ClientShareStatus::Connecting);
        }

        // Apply regions -> PathPolicy.
        self.update_policy(regions.clone(), false);
        self.reconstruct_client_holds(&bound_share_id);
        self.send_tripwire_reports(&conn)?;

        // ---- Deletion-ledger exchange (server speaks first, we reply) ----
        debug!("filesync session: waiting for server LedgerExchange");
        let mut peer_ledger_entries = loop {
            match recv_with_heartbeat(&conn)? {
                Message::LedgerExchange { entries } => break entries,
                Message::TripwireReport { .. } => continue,
                Message::TripwireReportAck {
                    client_ref,
                    hold_id,
                    count,
                    reason,
                } => {
                    handle_tripwire_report_ack(
                        &self.tripwire,
                        &self.status,
                        &client_ref,
                        hold_id,
                        count,
                        reason,
                    );
                }
                Message::TripwireHold { hold_id, count } => {
                    self.tripwire.lock().waiting_inbound_hold = Some((hold_id.clone(), count));
                    self.set_status(ClientShareStatus::WaitingAdmin { hold_id, count });
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "tripwire_hold: server holds inbound deletes",
                    ));
                }
                Message::TripwireResolved {
                    hold_id,
                    discard,
                    paths,
                    done,
                } => {
                    self.handle_server_resolved(&conn, &hold_id, discard, paths, done);
                    if !discard || done {
                        return Err(io::Error::new(
                            io::ErrorKind::Interrupted,
                            "tripwire_resync: hold resolved",
                        ));
                    }
                }
                Message::PermissionDenied { reason, paths } => {
                    self.handle_permission_denied(&reason, &paths);
                }
                Message::AccessChanged { regions } => {
                    self.update_policy(regions, true);
                }
                Message::AccessRevoked { reason } => {
                    self.set_status(ClientShareStatus::Revoked);
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("access_revoked: {reason}"),
                    ));
                }
                Message::Rejected { code, reason } => {
                    error!(
                        "filesync session: rejected while waiting for LedgerExchange ({code}): {reason}"
                    );
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        reject_error_text(code, &reason),
                    ));
                }
                other => {
                    error!("filesync session: expected LedgerExchange from server");
                    debug!(
                        "filesync session: unexpected message instead of LedgerExchange: {other:?}"
                    );
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "filesync: expected LedgerExchange",
                    ));
                }
            }
        };
        common::clamp_ledger_entries(&mut peer_ledger_entries, "server", "filesync session");
        let merged = self.engine.merge_ledger(peer_ledger_entries);
        debug!("filesync session: merged {merged} tombstone(s) from server");
        conn.send(&Message::LedgerExchange {
            entries: self.engine.ledger_entries_unheld(),
        })?;
        debug!("filesync session: sent LedgerExchange to server");

        // ---- Action-journal drain: user actions captured while disconnected
        // reach the server before manifests are exchanged, so the server does
        // not re-send paths this client deleted or renamed offline.
        let drained = {
            let mut send = |msg: Message| conn.send(&msg);
            let mut await_ack = |upto: u64| {
                await_action_ack(
                    &conn,
                    upto,
                    &self.engine,
                    &self.status,
                    &self.gui_state,
                    &self.tripwire,
                )
            };
            drain_action_journal(&self.engine, &mut send, &mut await_ack)?
        };
        if drained.settled_entries > 0 {
            info!(
                "filesync: delivered {} journalled action(s) to server ({} file(s), {} B)",
                drained.settled_entries, drained.files_sent, drained.bytes_sent
            );
        }

        debug!(
            "filesync session: scanning local root {:?}",
            self.engine.root()
        );
        let local_scan = match self.engine.scan() {
            Ok(m) => m,
            Err(e) if e.to_string().contains("offline") || self.engine.ledger_error().is_some() => {
                let msg = self
                    .engine
                    .ledger_error()
                    .map(|err| format!("sync_suspended: ledger unreadable or corrupt: {err}"))
                    .unwrap_or_else(|| e.to_string());
                self.set_status(ClientShareStatus::Offline(msg.clone()));
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    format!("share_offline: {msg}"),
                ));
            }
            Err(e) => return Err(e),
        };
        let scan_report = self.engine.take_scan_report();
        if let Some(report) = scan_report {
            if self.record_client_rescan_hold(&bound_share_id, &report).is_some() {
                let _ = self.send_tripwire_reports(&conn);
            }
        }
        let scanned_local = local_scan.clone();
        let mut local = local_scan;
        self.merge_held_entries(&mut local);
        let (l_files, l_dirs, l_bytes) = count_manifest(&local);
        debug!(
            "filesync session: local manifest — {} file(s) {} dir(s) {} B total",
            l_files, l_dirs, l_bytes
        );

        if let Some(ref gs) = self.gui_state {
            let mut s = gs.write();
            s.file_count = l_files;
            s.dir_count = l_dirs;
            s.total_bytes = l_bytes;
        }

        // Read-only/mixed: omit paths below Editor from the manifest we send,
        // so the server always wins (re-sends its copy; local diffs are moved
        // to trash on apply). Held tripwire entries are sent with their old
        // metadata so the server does not resurrect held deletes.
        {
            let pol = self.engine.policy();
            local.files.retain(|p, _| pol.can_write(p) || self.engine.is_path_held(p));
        }
        debug!("filesync session: sending local ManifestExchange");
        conn.send(&Message::ManifestExchange(local.clone()))?;

        debug!("filesync session: waiting for server ManifestExchange");
        let remote = loop {
            match recv_with_heartbeat(&conn)? {
                Message::ManifestExchange(m) => break m,
                Message::PermissionDenied { reason, paths } => {
                    self.handle_permission_denied(&reason, &paths);
                    continue;
                }
                Message::AccessChanged { regions } => {
                    self.update_policy(regions, true);
                    continue;
                }
                Message::AccessRevoked { reason } => {
                    self.set_status(ClientShareStatus::Revoked);
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("access_revoked: {reason}"),
                    ));
                }
                Message::TripwireReportAck {
                    client_ref,
                    hold_id,
                    count,
                    reason,
                } => {
                    handle_tripwire_report_ack(
                        &self.tripwire,
                        &self.status,
                        &client_ref,
                        hold_id,
                        count,
                        reason,
                    );
                }
                Message::TripwireHold { hold_id, count } => {
                    self.tripwire.lock().waiting_inbound_hold = Some((hold_id.clone(), count));
                    self.set_status(ClientShareStatus::WaitingAdmin { hold_id, count });
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "tripwire_hold: server holds inbound deletes",
                    ));
                }
                Message::TripwireResolved {
                    hold_id,
                    discard,
                    paths,
                    done,
                } => {
                    self.handle_server_resolved(&conn, &hold_id, discard, paths, done);
                    if !discard || done {
                        return Err(io::Error::new(
                            io::ErrorKind::Interrupted,
                            "tripwire_resync: hold resolved",
                        ));
                    }
                    continue;
                }
                Message::Rejected { code, reason } => {
                    error!(
                        "filesync session: rejected while waiting for ManifestExchange ({code}): {reason}"
                    );
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        reject_error_text(code, &reason),
                    ));
                }
                other => {
                    error!("filesync session: expected ManifestExchange from server");
                    debug!(
                        "filesync session: unexpected message instead of ManifestExchange: {other:?}"
                    );
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "filesync: expected ManifestExchange",
                    ));
                }
            }
        };
        {
            let r_files = remote.files.values().filter(|m| !m.is_dir).count();
            let r_dirs = remote.files.values().filter(|m| m.is_dir).count();
            let r_bytes: u64 = remote.files.values().map(|m| m.size).sum();
            debug!(
                "filesync session: server manifest received — {} file(s) {} dir(s) {} B total",
                r_files, r_dirs, r_bytes
            );
        }

        // Local-only files under read-only/mixed regions are kept untouched
        // (never uploaded) and surfaced as local-only status/toast.
        let policy_now = self.engine.policy();
        let local_only: Vec<PathBuf> = scanned_local
            .files
            .iter()
            .filter(|(p, m)| {
                !m.is_dir
                    && !remote.files.contains_key(*p)
                    && !policy_now.can_write(p)
                    && !self.engine.is_path_held(p)
            })
            .map(|(p, _)| p.clone())
            .collect();
        {
            let mut st = self.status.write();
            st.local_only = local_only.clone();
            if !local_only.is_empty()
                && matches!(
                    st.status,
                    ClientShareStatus::Connecting | ClientShareStatus::Online
                )
            {
                st.status = ClientShareStatus::LocalOnly;
            }
        }
        if !local_only.is_empty() {
            info!(
                "filesync: {} local-only path(s) under read-only regions kept untouched",
                local_only.len()
            );
            if let Some(ref bus) = self.bus {
                bus.publish(
                    "filesync",
                    "filesync.local_only",
                    serde_json::json!({
                        "paths": local_only,
                    }),
                );
            }
            if let Some(ref gs) = self.gui_state {
                gs.write()
                    .log_event(format!("{} local-only file(s) kept local (read-only region)", local_only.len()));
            }
        }

        let bytes_incoming: u64 = manifest::compute_send_list(&remote, &local, true)
            .iter()
            .filter(|p| !self.engine.is_excluded(p))
            .filter_map(|p| remote.files.get(p))
            .filter(|m| !m.is_dir)
            .map(|m| m.size)
            .sum();
        if bytes_incoming > 0 {
            match common::check_disk_space(self.engine.root(), bytes_incoming) {
                Ok(avail) => {
                    debug!(
                        "filesync session: disk-space check OK — {} B available, {} B required",
                        avail, bytes_incoming
                    );
                }
                Err(_) => {
                    let avail = common::available_disk_space(self.engine.root()).unwrap_or(0);
                    error!(
                        "filesync: not enough disk space on client — \
                         {} B available, {} B required; aborting sync",
                        avail, bytes_incoming
                    );

                    let _ = conn.send(&Message::InsufficientDiskSpace {
                        available_bytes: avail,
                        required_bytes: bytes_incoming,
                    });
                    return Err(io::Error::new(
                        io::ErrorKind::StorageFull,
                        format!(
                            "filesync: client out of disk space: \
                             {} B available, {} B required",
                            avail, bytes_incoming
                        ),
                    ));
                }
            }
        }

        let expected_rx: u64 = remote
            .files
            .iter()
            .filter(|(p, m)| {
                !m.is_dir
                    && !local.files.contains_key(*p)
                    && !self.engine.is_excluded(p)
            })
            .map(|(_, m)| m.size)
            .sum();
        let expected_rx_files = remote
            .files
            .iter()
            .filter(|(p, m)| {
                !m.is_dir
                    && !local.files.contains_key(*p)
                    && !self.engine.is_excluded(p)
            })
            .count();
        let expected_tx: u64 = {
            let to_send_preview = manifest::compute_send_list(&local, &remote, false);
            to_send_preview
                .iter()
                .filter(|p| !self.engine.is_excluded(p))
                .filter_map(|p| local.files.get(p))
                .filter(|m| !m.is_dir)
                .map(|m| m.size)
                .sum()
        };
        let transfer_total = expected_rx + expected_tx;

        debug!(
            "filesync session: initial sync plan — expect_rx={} B ({} file(s)) expect_tx={} B total={} B",
            expected_rx, expected_rx_files, expected_tx, transfer_total
        );

        if let Some(ref gs) = self.gui_state {
            gs.write().transfer_total = transfer_total;
        }

        let sync_start = Instant::now();
        let mut files_received = 0usize;
        let mut dirs_received = 0usize;
        let mut bytes_received: u64 = 0;

        debug!("filesync session: entering initial-sync receive loop");
        loop {
            match recv_with_heartbeat(&conn)? {
                Message::Bundle(b) => {
                    let n_files = b
                        .files
                        .iter()
                        .filter(|f| {
                            !f.metadata.is_dir
                                && !self.engine.is_excluded(&f.metadata.rel_path)
                        })
                        .count();
                    let n_dirs = b
                        .files
                        .iter()
                        .filter(|f| {
                            f.metadata.is_dir
                                && !self.engine.is_excluded(&f.metadata.rel_path)
                        })
                        .count();
                    let bundle_bytes: u64 = b
                        .files
                        .iter()
                        .filter(|f| !self.engine.is_excluded(&f.metadata.rel_path))
                        .map(|f| f.metadata.size)
                        .sum();
                    debug!(
                        "filesync session: recv Bundle id={} files={} dirs={} size={} B (rx_total={} B)",
                        b.bundle_id, n_files, n_dirs, bundle_bytes,
                        bytes_received + bundle_bytes
                    );
                    let apply_result = self.engine.apply_bundle(&b)?;
                    let n = apply_result.written;
                    push_gui_conflicts(&self.gui_state, &self.engine, &apply_result.conflicts);
                    let mut delta_files = 0u64;
                    let mut delta_bytes = 0u64;
                    for fd in &b.files {
                        if self.engine.is_excluded(&fd.metadata.rel_path) {
                            continue;
                        }
                        if fd.metadata.is_dir {
                            dirs_received += 1;
                        } else {
                            files_received += 1;
                            bytes_received += fd.metadata.size;
                            delta_files += 1;
                            delta_bytes += fd.metadata.size;
                        }
                    }

                    if let Some(ref gs) = self.gui_state {
                        let mut s = gs.write();
                        s.files_received += delta_files;
                        s.bytes_received += delta_bytes;
                        s.transfer_done += delta_bytes;
                    }
                    info!("filesync: initial sync +{n} file(s) from server");
                    common::publish_changed(&self.bus, &b, "server");
                }
                Message::LargeFileStart {
                    ref metadata,
                    total_chunks,
                    action_ms,
                    base_hash,
                } => {
                    debug!(
                        "filesync session: recv LargeFileStart path={:?} size={} B chunks={} (~{} B/chunk)",
                        metadata.rel_path, metadata.size, total_chunks,
                        metadata.size / total_chunks.max(1) as u64
                    );
                    if self.engine.is_excluded(&metadata.rel_path) {
                        debug!(
                            "filesync session: skipping excluded LargeFileStart {:?}",
                            metadata.rel_path
                        );
                    } else {
                        self.engine.begin_large_file_with_action_and_base(
                            metadata.clone(),
                            total_chunks,
                            action_ms,
                            base_hash,
                        )?;
                    }
                }
                Message::LargeFileChunk {
                    ref path,
                    chunk_index,
                    ref data,
                } => {
                    debug!(
                        "filesync session: recv LargeFileChunk path={path:?} chunk={chunk_index} size={} B rx_total={} B",
                        data.len(), bytes_received
                    );
                    if self.engine.is_excluded(path) {
                        debug!("filesync session: skipping excluded LargeFileChunk {path:?}");
                        continue;
                    }
                    bytes_received += data.len() as u64;

                    if let Some(ref gs) = self.gui_state {
                        let mut s = gs.write();
                        s.bytes_received += data.len() as u64;
                        s.transfer_done += data.len() as u64;
                    }
                    match self
                        .engine
                        .receive_large_file_chunk(path, chunk_index, data)?
                    {
                        crate::sync_engine::ChunkResult::ReadyToCommit(hash) => {
                            debug!(
                                "filesync session: all chunks present early for {path:?}, committing"
                            );
                            self.engine.commit_large_file(path, hash)?;
                            files_received += 1;
                            if let Some(ref gs) = self.gui_state {
                                gs.write().files_received += 1;
                            }
                            info!("filesync: initial sync large file committed {path:?} (after retransmit)");
                        }
                        crate::sync_engine::ChunkResult::Pending => {}
                    }
                }
                Message::LargeFileEnd {
                    ref path,
                    final_hash,
                } => {
                    debug!("filesync session: recv LargeFileEnd path={path:?}");
                    if self.engine.is_excluded(path) {
                        debug!("filesync session: skipping excluded LargeFileEnd {path:?}");
                        self.engine.abort_large_file(path);
                        continue;
                    }
                    match self.engine.finish_large_file(path, final_hash)? {
                        crate::sync_engine::FinishResult::Committed => {
                            files_received += 1;
                            if let Some(ref gs) = self.gui_state {
                                gs.write().files_received += 1;
                            }
                            debug!(
                                "filesync session: large file committed {path:?} (files_received={})",
                                files_received
                            );
                            info!("filesync: initial sync large file committed {path:?}");
                        }
                        crate::sync_engine::FinishResult::CommittedWithConflict(ci) => {
                            files_received += 1;
                            if let Some(ref gs) = self.gui_state {
                                gs.write().files_received += 1;
                            }
                            debug!(
                                "filesync session: large file committed {path:?} (files_received={})",
                                files_received
                            );
                            warn!(
                                "filesync: initial sync large file committed {path:?} \
                                 (conflict copy: {:?})",
                                ci.conflict_copy_path
                            );
                            push_gui_conflicts(&self.gui_state, &self.engine, &[ci]);
                        }
                        crate::sync_engine::FinishResult::MissingChunks(indices) => {
                            warn!(
                                "filesync: initial sync {path:?} missing {} chunk(s), requesting retransmit",
                                indices.len()
                            );
                            debug!(
                                "filesync session: missing chunk indices for {path:?}: {indices:?}"
                            );
                            conn.send_with_heartbeat(&Message::RequestChunks {
                                path: path.clone(),
                                chunk_indices: indices,
                            })?;
                        }
                    }
                }
                Message::Delete {
                    paths,
                    deleted_at_ms,
                    deleter,
                } => {
                    debug!(
                        "filesync session: recv Delete {} path(s) during initial sync",
                        paths.len()
                    );
                    if let Err(e) = common::handle_recv_delete_with_meta(
                        &self.engine,
                        &paths,
                        deleted_at_ms,
                        &deleter,
                        "server",
                        &self.bus,
                        "filesync session",
                        Some(&bound_share_id),
                    ) {
                        error!("filesync session: apply_deletes during initial sync: {e}");
                    }
                    if let Some(ref gs) = self.gui_state {
                        gs.write().begin_sync_activity();
                    }
                }
                Message::SyncComplete => {
                    debug!(
                        "filesync session: received SyncComplete — files_received={} dirs_received={} bytes_received={} B elapsed={}ms",
                        files_received, dirs_received, bytes_received,
                        sync_start.elapsed().as_millis()
                    );
                    break;
                }
                Message::InsufficientDiskSpace {
                    available_bytes,
                    required_bytes,
                } => {
                    error!(
                        "filesync session: server reports insufficient disk space — \
                         {} B available, {} B required; aborting sync",
                        available_bytes, required_bytes
                    );
                    return Err(io::Error::new(
                        io::ErrorKind::StorageFull,
                        format!(
                            "filesync: server out of disk space: \
                             {} B available, {} B required",
                            available_bytes, required_bytes
                        ),
                    ));
                }
                Message::PermissionDenied { reason, paths } => {
                    self.handle_permission_denied(&reason, &paths);
                }
                Message::AccessChanged { regions } => {
                    self.update_policy(regions, true);
                }
                Message::AccessRevoked { reason } => {
                    self.set_status(ClientShareStatus::Revoked);
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("access_revoked: {reason}"),
                    ));
                }
                Message::TripwireReportAck {
                    client_ref,
                    hold_id,
                    count,
                    reason,
                } => {
                    handle_tripwire_report_ack(
                        &self.tripwire,
                        &self.status,
                        &client_ref,
                        hold_id,
                        count,
                        reason,
                    );
                }
                Message::TripwireHold { hold_id, count } => {
                    self.tripwire.lock().waiting_inbound_hold = Some((hold_id.clone(), count));
                    self.set_status(ClientShareStatus::WaitingAdmin { hold_id, count });
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "tripwire_hold: server holds inbound deletes",
                    ));
                }
                Message::TripwireResolved {
                    hold_id,
                    discard,
                    paths,
                    done,
                } => {
                    self.handle_server_resolved(&conn, &hold_id, discard, paths, done);
                    if !discard || done {
                        return Err(io::Error::new(
                            io::ErrorKind::Interrupted,
                            "tripwire_resync: hold resolved",
                        ));
                    }
                }
                Message::Rejected { code, reason } => {
                    error!(
                        "filesync session: rejected during initial sync ({code}): {reason}"
                    );
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        reject_error_text(code, &reason),
                    ));
                }
                other => {
                    warn!("filesync session: unexpected message during initial-sync recv phase");
                    debug!("filesync session: unexpected message variant: {other:?}");
                }
            }
        }

        let policy_send = self.engine.policy();
        let to_send: Vec<PathBuf> = manifest::compute_send_list(&local, &remote, false)
            .into_iter()
            .filter(|p| {
                !self.engine.is_excluded(p)
                    && policy_send.can_write(p)
                    && !self.engine.is_path_held(p)
            })
            .collect();
        let snap = self.engine.ledger_snapshot();
        let (mut to_send, recreated) =
            manifest::filter_resurrected(to_send, &local, Some(&snap));
        // Tombstone wins over our stale copy: converge by deleting locally
        // while preserving the original tombstone stamp (never re-stamp).
        to_send.sort();
        to_send.dedup();
        // Refresh: veto step changed disk + manifest.
        let local = self.engine.get_manifest();
        // Tell the server about deletes it missed while we were offline.
        for (path, deleted_at_ms, deleter) in compute_deletes_to_push(&local, &remote, &snap) {
            if self.engine.is_excluded(&path)
                || !self.engine.can_write(&path)
                || self.engine.is_path_held(&path)
            {
                continue;
            }
            debug!("filesync session: pushing missed delete {path:?} to server");
            conn.send(&Message::Delete {
                paths: vec![path],
                deleted_at_ms,
                deleter,
            })?;
        }
        let files_sent = to_send
            .iter()
            .filter(|p| local.files.get(*p).map(|m| !m.is_dir).unwrap_or(false))
            .count();
        let bytes_sent: u64 = to_send
            .iter()
            .filter_map(|p| local.files.get(p))
            .map(|m| m.size)
            .sum();

        debug!(
            "filesync session: send phase — {} path(s): {} file(s) {} B",
            to_send.len(),
            files_sent,
            bytes_sent
        );

        if !to_send.is_empty() {
            info!("filesync: sending {} file(s) to server", to_send.len());
            self.engine.send_paths(&to_send, &conn)?;
            if let Some(ref gs) = self.gui_state {
                gs.write().transfer_done += bytes_sent;
            }
            debug!("filesync session: send_paths complete");
        }
        // Legitimate recreates were just uploaded — lift their tombstones.
        self.engine.clear_tombstones(&recreated);

        debug!("filesync session: sending SyncComplete to server");
        conn.send(&Message::SyncComplete)?;

        let sync_duration_ms = sync_start.elapsed().as_millis() as u64;

        let manifest_snap = self.engine.get_manifest();
        let (local_file_count, local_dir_count, local_total_bytes) = count_manifest(&manifest_snap);

        if let Some(ref gs) = self.gui_state {
            let mut s = gs.write();
            s.files_sent += files_sent as u64;
            s.bytes_sent += bytes_sent;
            s.transfer_total = 0;
            s.transfer_done = 0;
            s.status = ConnectionStatus::Idle;
            s.last_connected = Some(Instant::now());
            s.file_count = local_file_count;
            s.dir_count = local_dir_count;
            s.total_bytes = local_total_bytes;
        }

        debug!(
            "filesync session: sync complete in {}ms — sent {} file(s) {} B | received {} file(s) {} dir(s) {} B | local {} file(s) {} dir(s) {} B",
            sync_duration_ms,
            files_sent, bytes_sent,
            files_received, dirs_received, bytes_received,
            local_file_count, local_dir_count, local_total_bytes
        );

        if let Some(ref bus) = self.bus {
            bus.publish(
                "filesync",
                "filesync.sync_stats",
                serde_json::json!({
                    "node":            self.engine.node_id(),
                    "peer":            "server",
                    "role":            "client",
                    "files_sent":      files_sent,
                    "bytes_sent":      bytes_sent,
                    "files_received":  files_received,
                    "dirs_received":   dirs_received,
                    "bytes_received":  bytes_received,
                    "duration_ms":     sync_duration_ms,
                }),
            );

            bus.publish(
                "filesync",
                "filesync.sync_complete",
                serde_json::json!({
                    "node":             self.engine.node_id(),
                    "files_sent":       files_sent,
                    "files_received":   files_received,
                    "bytes_sent":       bytes_sent,
                    "bytes_received":   bytes_received,
                    "duration_ms":      sync_duration_ms,
                    "local_file_count": local_file_count,
                    "local_dir_count":  local_dir_count,
                    "local_total_bytes": local_total_bytes,
                }),
            );
        }

        info!("filesync: initial sync complete");

        {
            let mut st = self.status.write();
            if !matches!(
                st.status,
                ClientShareStatus::WaitingAdmin { .. }
                    | ClientShareStatus::Revoked
                    | ClientShareStatus::HardError(_)
                    | ClientShareStatus::NeedsAdopt
                    | ClientShareStatus::Offline(_)
            ) {
                st.status = if st.detached {
                    ClientShareStatus::Detached
                } else if !st.local_only.is_empty() {
                    ClientShareStatus::LocalOnly
                } else if !self.engine.policy().is_full() {
                    ClientShareStatus::ReadOnly
                } else {
                    ClientShareStatus::Online
                };
            }
        }

        let (ack_tx, ack_rx) = bounded::<u64>(16);
        let (shut_tx, shut_rx) = bounded::<()>(1);

        let eng_r = self.engine.clone();
        let conn_r = conn.clone();
        let bus_r = self.bus.clone();
        let gui_state_r = self.gui_state.clone();
        let status_r = Arc::clone(&self.status);
        let tripwire_r = Arc::clone(&self.tripwire);
        let share_id_r = bound_share_id.clone();
        debug!("filesync session: spawning recv-loop thread");
        let recv_handle = thread::Builder::new()
            .name("recv-srv".into())
            .spawn(move || {
                recv_loop(
                    eng_r,
                    conn_r,
                    bus_r,
                    gui_state_r,
                    ack_tx,
                    status_r,
                    tripwire_r,
                    share_id_r,
                );
                let _ = shut_tx.send(());
            })?;

        debug!("filesync session: entering send-loop");
        send_loop(
            self.engine.clone(),
            conn.clone(),
            shut_rx,
            ack_rx,
            self.bus.clone(),
            self.gui_state.clone(),
            Arc::clone(&self.status),
            Arc::clone(&self.tripwire),
            bound_share_id.clone(),
        );

        debug!("filesync session: send-loop returned, shutting down connection");
        conn.shutdown();
        recv_handle.join().ok();
        debug!("filesync session: recv-loop thread joined, session complete");
        match self.status.read().status.clone() {
            ClientShareStatus::Revoked => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "access_revoked: server revoked access",
                ));
            }
            ClientShareStatus::WaitingAdmin { .. }
                if self.tripwire.lock().waiting_inbound_hold.is_some() =>
            {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "tripwire_hold: inbound delete hold active",
                ));
            }
            _ => {}
        }
        Ok(())
    }
}

fn connect_tcp_timeout(server_addr: &str) -> io::Result<TcpStream> {
    let timeout = Duration::from_secs(HANDSHAKE_TIMEOUT_SECS);
    let addrs: Vec<_> = server_addr.to_socket_addrs()?.collect();
    if addrs.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("no socket addresses resolved for {server_addr}"),
        ));
    }
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::TimedOut, "TCP connect timed out")
    }))
}

fn open_connection(
    server_addr: &str,
    identity_dir: &Path,
    tls_config: Arc<rustls::ClientConfig>,
) -> io::Result<Arc<Connection>> {
    debug!("filesync session: opening TCP connection to {server_addr}");
    let stream = connect_tcp_timeout(server_addr).map_err(|e| {
        debug!(
            "filesync session: TCP connect to {server_addr} failed (kind={:?}): {e}",
            e.kind()
        );
        e
    })?;
    stream.set_read_timeout(Some(Duration::from_secs(HANDSHAKE_TIMEOUT_SECS)))?;
    stream.set_write_timeout(Some(Duration::from_secs(HANDSHAKE_TIMEOUT_SECS)))?;
    debug!(
        "filesync session: TCP connected — local={:?} peer={:?}",
        stream.local_addr(),
        stream.peer_addr()
    );

    let server_name = rustls::pki_types::ServerName::try_from("filesync.local")
        .expect("static server name is valid")
        .to_owned();

    debug!("filesync session: TLS handshake starting");
    let conn = Arc::new(
        Connection::new_client_pre_approval(stream, tls_config, server_name).map_err(|e| {
            error!(
                "filesync session: TLS handshake with {server_addr} failed (kind={:?}): {e}",
                e.kind()
            );
            e
        })?,
    );
    debug!("filesync session: TLS 1.3 handshake complete");

    {
        let known_servers_path = identity_dir.join("known_servers.toml");
        let mut ks = KnownServers::load_or_create(&known_servers_path);

        // Fail closed: a corrupt/unreadable known_servers store must never be
        // silently treated as empty (which would TOFU-pin a fresh server key
        // and could mask a downgrade/tampering). Refuse the connection instead.
        if let Some(err) = ks.load_error() {
            let kind = ks.load_error_kind().unwrap_or(io::ErrorKind::InvalidData);
            let msg = format!(
                "filesync: refusing connection to {server_addr}: known_servers store \
                 {known_servers_path:?} is corrupt or unreadable ({err}); refusing TOFU re-pin. \
                 Fix or delete the file to explicitly re-trust."
            );
            error!("{msg}");
            conn.shutdown();
            return Err(io::Error::new(kind, msg));
        }

        match &conn.peer_cert {
            None => {
                warn!("filesync session: server did not present a certificate — cannot verify identity");
            }
            Some(der) => {
                let server_fp = cert_fingerprint(der);
                match ks.get_fingerprint(server_addr) {
                    None => {
                        info!(
                            "filesync: trusting new server {} — pinning fingerprint {}… \
                             (delete {:?} to re-trust after cert rotation)",
                            server_addr,
                            &server_fp[..16],
                            known_servers_path
                        );
                        if let Err(e) = ks.try_pin(server_addr, &server_fp) {
                            let msg = format!(
                                "filesync: refusing connection to {server_addr}: failed to persist \
                                 server fingerprint to {known_servers_path:?}: {e}"
                            );
                            error!("{msg}");
                            conn.shutdown();
                            return Err(io::Error::new(e.kind(), msg));
                        }
                    }
                    Some(stored_fp) if stored_fp == server_fp => {
                        debug!(
                            "filesync session: server fingerprint verified for {server_addr}"
                        );
                    }
                    Some(stored_fp) => {
                        let msg = format!(
                            "filesync: SERVER FINGERPRINT MISMATCH for {server_addr}! \
                             Stored: {}…  Got: {}…  \
                             If the server legitimately regenerated its certificate, \
                             delete {:?} to re-trust.",
                            &stored_fp[..16],
                            &server_fp[..16],
                            known_servers_path
                        );
                        error!("{msg}");
                        conn.shutdown();
                        return Err(io::Error::new(io::ErrorKind::PermissionDenied, msg));
                    }
                }
            }
        }
    }
    Ok(conn)
}

/// One-shot ShareList fetch used by revoked polling and the GUI share picker.
pub fn fetch_share_list(
    server_addr: &str,
    identity_dir: &Path,
    tls_config: Arc<rustls::ClientConfig>,
    node_id: &str,
) -> io::Result<Vec<ShareListItem>> {
    let conn = open_connection(server_addr, identity_dir, tls_config)?;
    let result = (|| -> io::Result<Vec<ShareListItem>> {
        conn.send(&Message::Hello {
            node_id: node_id.to_string(),
            protocol_version: PROTOCOL_VERSION,
            credential: None,
        })?;
        match recv_with_heartbeat(&conn)? {
            Message::Hello {
                protocol_version, ..
            } => {
                if protocol_version != PROTOCOL_VERSION {
                    let reason = format!(
                        "protocol version mismatch — client={PROTOCOL_VERSION}, server={protocol_version}"
                    );
                    let _ = conn.send(&Message::Rejected {
                        code: RejectCode::VersionMismatch,
                        reason: reason.clone(),
                    });
                    return Err(io::Error::new(io::ErrorKind::InvalidData, reason));
                }
            }
            Message::ApprovalPending { .. } => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "awaiting_approval",
                ));
            }
            Message::Rejected { code, reason } => {
                let msg = if code == RejectCode::ResyncRequired {
                    reject_error_text(code, &reason)
                } else {
                    format!("client_rejected ({code}): {reason}")
                };
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, msg));
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("filesync: expected Hello from server, got {other:?}"),
                ));
            }
        }
        conn.send(&Message::ShareListRequest)?;
        loop {
            match recv_with_heartbeat(&conn)? {
                Message::ShareList { shares } => return Ok(shares),
                Message::Rejected { code, reason } => {
                    let msg = if code == RejectCode::ResyncRequired {
                        reject_error_text(code, &reason)
                    } else {
                        format!("client_rejected ({code}): {reason}")
                    };
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, msg));
                }
                Message::Ping | Message::Pong => continue,
                Message::AccessRevoked { reason } => {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("access_revoked: {reason}"),
                    ));
                }
                other => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("filesync: expected ShareList, got {other:?}"),
                    ));
                }
            }
        }
    })();
    conn.shutdown();
    result
}

fn local_disk_files(root: &Path) -> Vec<PathBuf> {
    let Ok(safe) = bytehive_core::safefs::SafeRoot::open(root) else {
        return Vec::new();
    };
    let (entries, _) = safe.walk();
    entries
        .into_iter()
        .filter(|(_, kind)| *kind == bytehive_core::safefs::EntryKind::File)
        .map(|(rp, _)| rp.as_path().to_path_buf())
        .collect()
}

fn apply_access_changed_live(
    engine: &Arc<SyncEngine>,
    status: &SharedClientStatus,
    regions: Vec<(String, Role)>,
) {
    let old = engine.policy();
    let mut new = PathPolicy::from_regions(regions);
    let mut candidates: Vec<PathBuf> = engine.get_manifest().files.keys().cloned().collect();
    let snap = engine.ledger_snapshot();
    candidates.extend(snap.iter().map(|(p, _)| p.clone()));
    candidates.extend(snap.alive_iter().map(|(p, _)| p.clone()));
    for e in engine.journal().snapshot() {
        candidates.push(e.path.clone());
        if let JournalOp::Rename { to } = e.op {
            candidates.push(to);
        }
    }
    let narrowed = PathPolicy::narrowed_paths(&old, &new, candidates.iter());
    if !narrowed.is_empty() {
        engine.forget_paths(&narrowed);
        info!(
            "filesync: AccessChanged narrowed — forgot {} metadata path(s), locals kept",
            narrowed.len()
        );
    }
    let mut lost = false;
    for (prefix, old_role) in old.regions() {
        if old_role.can_read() && new.role_of_prefix(prefix) == Role::None {
            new.mark_detached(prefix);
            lost = true;
        }
    }
    let manifest = engine.get_manifest();
    let mut newly: Vec<PathBuf> = manifest
        .files
        .iter()
        .filter(|(p, m)| {
            !m.is_dir
                && !old.can_write(p)
                && new.can_write(p)
                && !engine.is_path_held(p)
                && !engine.is_excluded(p)
        })
        .map(|(p, _)| p.clone())
        .collect();
    for p in local_disk_files(engine.root()) {
        if !old.can_write(&p)
            && new.can_write(&p)
            && !engine.is_path_held(&p)
            && !engine.is_excluded(&p)
        {
            newly.push(p);
        }
    }
    newly.sort();
    newly.dedup();
    engine.set_policy(new.clone());
    if !newly.is_empty() {
        let now = crate::ledger::now_ms();
        for p in &newly {
            engine.stage_live_action(p, now);
            let base = engine.current_base_hash(p);
            let _ = engine.journal().upsert(p.clone(), now, base);
        }
        debug!(
            "filesync: AccessChanged re-granted editor on {} path(s) — queued upload",
            newly.len()
        );
    }
    let mut st = status.write();
    st.detached = st.detached || lost;
    st.read_only = !new.is_full();
    if !matches!(
        st.status,
        ClientShareStatus::WaitingAdmin { .. }
            | ClientShareStatus::Revoked
            | ClientShareStatus::HardError(_)
            | ClientShareStatus::NeedsAdopt
            | ClientShareStatus::Offline(_)
    ) {
        st.status = if st.detached {
            ClientShareStatus::Detached
        } else if !st.local_only.is_empty() {
            ClientShareStatus::LocalOnly
        } else if !new.is_full() {
            ClientShareStatus::ReadOnly
        } else {
            ClientShareStatus::Online
        };
    }
}

fn reject_error_text(code: RejectCode, reason: &str) -> String {
    if code == RejectCode::ResyncRequired {
        format!("resync_required: Resync requires admin approval: {reason}")
    } else {
        format!("client_rejected: {reason}")
    }
}

fn handle_permission_denied_live(
    engine: &Arc<SyncEngine>,
    status: &SharedClientStatus,
    gui_state: &Option<SharedState>,
    reason: &str,
    paths: &[PathBuf],
) {
    if paths.is_empty() {
        return;
    }
    let _ = engine.journal().forget_paths(paths);
    engine.forget_ledger_paths(paths);
    {
        let mut s = status.write();
        s.permission_denied.extend(paths.iter().cloned());
        s.permission_denied.sort();
        s.permission_denied.dedup();
    }
    warn!("filesync recv: server denied {} path(s): {reason}", paths.len());
    if let Some(ref gs) = gui_state {
        gs.write()
            .log_event(format!("Permission denied for {} path(s): {reason}", paths.len()));
    }
}

fn handle_resolved_live(
    engine: &Arc<SyncEngine>,
    tripwire: &Arc<Mutex<ClientTripwireState>>,
    status: &SharedClientStatus,
    conn: &Connection,
    hold_id: &str,
    discard: bool,
    paths: Vec<PathBuf>,
    done: bool,
) {
    apply_server_resolved(engine, tripwire, status, conn, hold_id, discard, paths, done);
}

/// Bind a server-generated hold id from `TripwireReportAck` to the local hold
/// correlated by `client_ref`. On rejection (`hold_id == None`) the local
/// held state and tombstones are kept (client backs off).
fn handle_tripwire_report_ack(
    tripwire: &Arc<Mutex<ClientTripwireState>>,
    status: &SharedClientStatus,
    client_ref: &str,
    hold_id: Option<String>,
    count: u64,
    reason: Option<String>,
) {
    match hold_id {
        Some(id) => {
            let old_id = {
                let mut state = tripwire.lock();
                match state
                    .holds
                    .iter_mut()
                    .find(|h| h.client_ref == client_ref)
                {
                    Some(h) => {
                        let old = h.status_hold_id();
                        h.server_hold_id = Some(id.clone());
                        h.count = h.count.max(count);
                        Some(old)
                    }
                    None => None,
                }
            };
            let Some(old) = old_id else {
                debug!(
                    "filesync: TripwireReportAck for unknown client_ref {client_ref} (hold {id})"
                );
                return;
            };
            {
                let mut s = status.write();
                let should_update = matches!(
                    &s.status,
                    ClientShareStatus::WaitingAdmin { hold_id: cur, .. }
                        if cur == client_ref || cur == &old || cur == &id
                );
                if should_update {
                    let cur_count = match &s.status {
                        ClientShareStatus::WaitingAdmin { count, .. } => *count,
                        _ => count,
                    };
                    s.status = ClientShareStatus::WaitingAdmin {
                        hold_id: id.clone(),
                        count: cur_count.max(count),
                    };
                }
            }
            debug!("filesync: TripwireReportAck bound client_ref={client_ref} → server hold {id}");
        }
        None => {
            warn!(
                "filesync: TripwireReport rejected for client_ref={client_ref} count={count}: {}",
                reason.as_deref().unwrap_or("no reason given")
            );
            // Keep local held paths/tombstones; status stays WaitingAdmin so
            // run() backs off before retrying.
        }
    }
}

/// Snapshot current client-rescan holds and send one `TripwireReport` per hold.
/// Shared by the handshake report pass, the live periodic retry, and tests.
fn send_hold_reports(
    tripwire: &Arc<Mutex<ClientTripwireState>>,
    conn: &Connection,
) -> io::Result<usize> {
    let reports: Vec<(String, u64, Vec<PathBuf>)> = {
        let state = tripwire.lock();
        state
            .holds
            .iter()
            .map(|h| {
                (
                    h.client_ref.clone(),
                    h.count,
                    tripwire::sample_of(&h.paths),
                )
            })
            .collect()
    };
    let sent = reports.len();
    for (client_ref, count, sample) in reports {
        debug!("filesync: sending TripwireReport client_ref={client_ref} count={count}");
        conn.send(&Message::TripwireReport {
            client_ref,
            count,
            sample,
        })?;
    }
    Ok(sent)
}

/// Shared handling for `TripwireResolved` (handshake and live receive paths).
/// Matches by the server-generated `server_hold_id` if known, falling back to
/// the client correlation ref/legacy id; unknown ids are ignored gracefully.
#[allow(clippy::too_many_arguments)]
fn apply_server_resolved(
    engine: &Arc<SyncEngine>,
    tripwire: &Arc<Mutex<ClientTripwireState>>,
    status: &SharedClientStatus,
    conn: &Connection,
    hold_id: &str,
    discard: bool,
    paths: Vec<PathBuf>,
    done: bool,
) {
    let (known, status_ids) = {
        let state = tripwire.lock();
        let pos = state.holds.iter().position(|h| h.matches_server_id(hold_id));
        let inbound = state
            .waiting_inbound_hold
            .as_ref()
            .map(|(h, _)| h == hold_id)
            .unwrap_or(false);
        let pending = state.pending_discard.contains_key(hold_id);
        let mut ids = vec![hold_id.to_string()];
        if let Some(p) = pos {
            let h = &state.holds[p];
            ids.push(h.client_ref.clone());
            if let Some(sid) = &h.server_hold_id {
                ids.push(sid.clone());
            }
        }
        (pos.is_some() || inbound || pending, ids)
    };
    if !known {
        if discard {
            let done_paths = {
                let mut state = tripwire.lock();
                let entry = state
                    .pending_discard
                    .entry(hold_id.to_string())
                    .or_default();
                entry.extend(paths);
                if done {
                    state.pending_discard.remove(hold_id)
                } else {
                    None
                }
            };
            let Some(mut forget) = done_paths else {
                debug!("filesync: accumulating discard paths for unknown hold {hold_id}");
                return;
            };
            // Server sends the full chunked path list for inbound/live
            // discards. Even without a local hold record, forget the supplied
            // paths from journal/ledger/held state so a restarted client is
            // not stuck on a resolution it can no longer correlate.
            let (no_inbound, no_local_holds) = {
                let mut state = tripwire.lock();
                if state
                    .waiting_inbound_hold
                    .as_ref()
                    .map(|(h, _)| h == hold_id)
                    .unwrap_or(false)
                {
                    state.waiting_inbound_hold = None;
                }
                for h in state.holds.iter_mut() {
                    h.paths
                        .retain(|p| !forget.iter().any(|f| p == f || p.starts_with(f)));
                }
                state.holds.retain(|h| !h.paths.is_empty());
                (
                    state.waiting_inbound_hold.is_none(),
                    state.holds.is_empty(),
                )
            };
            forget.sort();
            forget.dedup();
            if !forget.is_empty() {
                engine.forget_ledger_paths(&forget);
                let _ = engine.journal().forget_paths(&forget);
            }
            {
                let mut s = status.write();
                s.held_paths
                    .retain(|p| !forget.iter().any(|f| p == f || p.starts_with(f)));
                let matches = matches!(
                    &s.status,
                    ClientShareStatus::WaitingAdmin { hold_id: h, .. } if h == hold_id
                );
                let waiting = matches!(&s.status, ClientShareStatus::WaitingAdmin { .. });
                let stuck_empty_waiting = s.held_paths.is_empty() && waiting;
                let stale_waiting = waiting && no_inbound && no_local_holds;
                if matches || stuck_empty_waiting || stale_waiting {
                    s.status = ClientShareStatus::Online;
                }
            }
            info!(
                "filesync: tripwire {hold_id} discarded (unknown local hold) — forgot {} path(s), re-downloading server copies",
                forget.len()
            );
            return;
        }
        // Unknown Confirm: clear any matching stale held state; no path list
        // is carried on confirm and unrelated holds are untouched. Also clear
        // obviously stale WaitingAdmin state not backed by any local hold or
        // inbound hold (a resolution whose notification never arrived).
        let (no_inbound, no_local_holds) = {
            let mut state = tripwire.lock();
            state.pending_discard.remove(hold_id);
            if state
                .waiting_inbound_hold
                .as_ref()
                .map(|(h, _)| h == hold_id)
                .unwrap_or(false)
            {
                state.waiting_inbound_hold = None;
            }
            (
                state.waiting_inbound_hold.is_none(),
                state.holds.is_empty(),
            )
        };
        {
            let mut s = status.write();
            let matches = matches!(
                &s.status,
                ClientShareStatus::WaitingAdmin { hold_id: h, .. } if h == hold_id
            );
            let stale_waiting = matches!(&s.status, ClientShareStatus::WaitingAdmin { .. })
                && (s.held_paths.is_empty() || (no_inbound && no_local_holds));
            if matches || stale_waiting {
                s.held_paths.clear();
                s.status = ClientShareStatus::Online;
            }
        }
        info!(
            "filesync: tripwire {hold_id} confirmed (unknown local hold) — cleared stale held state"
        );
        return;
    }
    let status_matches = |cur: &str| -> bool { status_ids.iter().any(|id| id == cur) };
    if discard {
        let done_paths = {
            let mut state = tripwire.lock();
            let entry = state
                .pending_discard
                .entry(hold_id.to_string())
                .or_default();
            entry.extend(paths);
            if done {
                state.pending_discard.remove(hold_id)
            } else {
                None
            }
        };
        let Some(mut forget) = done_paths else {
            return;
        };
        {
            let mut state = tripwire.lock();
            if let Some(pos) = state
                .holds
                .iter()
                .position(|h| h.matches_server_id(hold_id))
            {
                let h = state.holds.remove(pos);
                forget.extend(h.paths);
            }
            if state
                .waiting_inbound_hold
                .as_ref()
                .map(|(h, _)| h == hold_id)
                .unwrap_or(false)
            {
                state.waiting_inbound_hold = None;
            }
        }
        forget.sort();
        forget.dedup();
        if !forget.is_empty() {
            engine.forget_ledger_paths(&forget);
            let _ = engine.journal().forget_paths(&forget);
        }
        {
            let mut s = status.write();
            s.held_paths
                .retain(|p| !forget.iter().any(|f| p == f || p.starts_with(f)));
            let matches = matches!(&s.status, ClientShareStatus::WaitingAdmin { hold_id: h, .. } if status_matches(h));
            if matches {
                s.status = ClientShareStatus::Online;
            }
        }
        info!(
            "filesync: tripwire {hold_id} discarded — forgot {} path(s), re-downloading server copies",
            forget.len()
        );
        conn.shutdown();
    } else {
        let removed_paths = {
            let mut state = tripwire.lock();
            if state
                .waiting_inbound_hold
                .as_ref()
                .map(|(h, _)| h == hold_id)
                .unwrap_or(false)
            {
                state.waiting_inbound_hold = None;
            }
            state
                .holds
                .iter()
                .position(|h| h.matches_server_id(hold_id))
                .map(|pos| state.holds.remove(pos).paths)
        };
        if let Some(paths) = removed_paths {
            engine.set_tombstone_origin(&paths, TombstoneOrigin::Other);
        }
        {
            let mut s = status.write();
            let matches = matches!(&s.status, ClientShareStatus::WaitingAdmin { hold_id: h, .. } if status_matches(h));
            if matches {
                s.status = ClientShareStatus::Online;
            }
            s.held_paths.clear();
        }
        info!("filesync: tripwire {hold_id} confirmed — releasing held deletes");
        conn.shutdown();
    }
}

/// Blocking recv with heartbeat maintenance: polls with a 2 s timeout so
/// Ping is sent while idle and a dead peer / suspend-resume gap trips the
/// heartbeat timeout (returned as Err) instead of hanging forever.
fn recv_with_heartbeat(conn: &Connection) -> io::Result<Message> {
    loop {
        match conn.recv_timeout(Duration::from_secs(HEARTBEAT_POLL_SECS)) {
            Ok(msg) => {
                // Keep heartbeats flowing even while continuously receiving
                // bulk traffic (e.g. a slow initial download), not only when
                // the recv queue is idle.
                conn.heartbeat_maintenance()?;
                return Ok(msg);
            }
            Err(e)
                if e.kind() == io::ErrorKind::TimedOut
                    || e.kind() == io::ErrorKind::WouldBlock =>
            {
                // Idle window: send Ping if due, trip timeout if peer is
                // stale (suspend recovery lands here on next check).
                conn.heartbeat_maintenance()?;
            }
            Err(e) => return Err(e),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn recv_loop(
    engine: Arc<SyncEngine>,
    conn: Arc<Connection>,
    bus: Option<Arc<MessageBus>>,
    gui_state: Option<SharedState>,
    acks: Sender<u64>,
    status: SharedClientStatus,
    tripwire: Arc<Mutex<ClientTripwireState>>,
    share_id: String,
) {
    let prefix = "filesync recv";
    debug!("{prefix}: loop started, waiting for incremental messages from server");
    loop {
        match recv_with_heartbeat(&conn) {
            Ok(Message::Bundle(b)) => {
                let n_files = b.files.iter().filter(|f| !f.metadata.is_dir).count();
                let n_dirs = b.files.iter().filter(|f| f.metadata.is_dir).count();
                let bundle_bytes: u64 = b.files.iter().map(|f| f.metadata.size).sum();
                debug!(
                    "{prefix}: Bundle id={} files={} dirs={} size={} B",
                    b.bundle_id, n_files, n_dirs, bundle_bytes
                );
                match common::handle_recv_bundle(&engine, &b, "server", &bus, prefix) {
                    Ok(applied) => {
                        if let Some(ref gs) = gui_state {
                            if applied.files_count > 0
                                || applied.dirs_count > 0
                                || applied.bytes > 0
                                || !applied.conflicts.is_empty()
                            {
                                let mut s = gs.write();
                                s.begin_sync_activity();
                                s.files_received += applied.files_count as u64;
                                s.bytes_received += applied.bytes;
                                s.transfer_done += applied.bytes;
                            }
                        }
                        push_gui_conflicts(&gui_state, &engine, &applied.conflicts);
                    }
                    Err(e) => error!("{prefix}: apply_bundle: {e}"),
                }

                // Send acknowledgment for this bundle
                let sequence_numbers: Vec<u64> = b
                    .files
                    .iter()
                    .map(|fd| fd.metadata.change_sequence)
                    .filter(|&seq| seq > 0)
                    .collect();

                if !sequence_numbers.is_empty() {
                    // Heartbeat-aware ack: never block the recv-loop under
                    // backpressure (slow link, queue full).
                    if let Err(e) = conn.send_with_heartbeat(&Message::ChangeAcknowledgment {
                        bundle_id: b.bundle_id,
                        sequence_numbers: sequence_numbers.clone(),
                    }) {
                        warn!(
                            "{prefix}: failed to send acknowledgment for bundle {}: {e}",
                            b.bundle_id
                        );
                    } else {
                        debug!(
                            "{prefix}: sent acknowledgment for bundle {} (sequences: {:?})",
                            b.bundle_id, sequence_numbers
                        );
                    }
                }
            }
            Ok(Message::LargeFileStart {
                ref metadata,
                total_chunks,
                action_ms,
                base_hash,
            }) => {
                if engine.is_excluded(&metadata.rel_path) {
                    debug!(
                        "{prefix}: skipping excluded LargeFileStart {:?}",
                        metadata.rel_path
                    );
                    continue;
                }
                debug!(
                    "{prefix}: LargeFileStart path={:?} size={} B chunks={}",
                    metadata.rel_path, metadata.size, total_chunks
                );
                if let Err(e) = common::handle_recv_large_file_start(
                    &engine,
                    metadata.clone(),
                    total_chunks,
                    action_ms,
                    base_hash,
                    "server",
                    prefix,
                ) {
                    error!("{prefix}: large_file_start: {e}");
                    engine.abort_large_file(&metadata.rel_path);
                }
                if let Some(ref gs) = gui_state {
                    gs.write().begin_sync_activity();
                }
            }
            Ok(Message::LargeFileChunk {
                ref path,
                chunk_index,
                ref data,
            }) => {
                if engine.is_excluded(path) {
                    debug!("{prefix}: skipping excluded LargeFileChunk {path:?}");
                    continue;
                }
                debug!(
                    "{prefix}: LargeFileChunk path={path:?} chunk={chunk_index} size={} B",
                    data.len()
                );
                if let Err(e) = common::handle_recv_large_file_chunk(
                    &engine,
                    path,
                    chunk_index,
                    data,
                    "server",
                    prefix,
                ) {
                    error!("{prefix}: large_file_chunk: {e}");
                    engine.abort_large_file(path);
                }
                if let Some(ref gs) = gui_state {
                    let mut s = gs.write();
                    s.begin_sync_activity();
                    s.bytes_received += data.len() as u64;
                    s.transfer_done += data.len() as u64;
                }
            }
            Ok(Message::LargeFileEnd {
                ref path,
                final_hash,
            }) => {
                if engine.is_excluded(path) {
                    debug!("{prefix}: skipping excluded LargeFileEnd {path:?}");
                    engine.abort_large_file(path);
                    continue;
                }
                debug!("{prefix}: LargeFileEnd path={path:?}");
                match common::handle_recv_large_file_end(
                    &engine, path, final_hash, "server", &bus, prefix,
                ) {
                    Ok(LargeFileEndOutcome::MissingChunks(indices)) => {
                        warn!(
                            "{prefix}: {path:?} missing {} chunk(s), requesting retransmit",
                            indices.len()
                        );
                        debug!("{prefix}: missing chunk indices for {path:?}: {indices:?}");
                        common::request_retransmit(&conn, path, indices, prefix);
                    }
                    Ok(LargeFileEndOutcome::Committed) => {
                        debug!("{prefix}: LargeFileEnd committed {path:?}");
                        if let Some(ref gs) = gui_state {
                            let mut s = gs.write();
                            s.begin_sync_activity();
                            s.files_received += 1;
                        }
                    }
                    Ok(LargeFileEndOutcome::CommittedWithConflict(ci)) => {
                        debug!("{prefix}: LargeFileEnd committed with conflict {path:?}");
                        if let Some(ref gs) = gui_state {
                            let mut s = gs.write();
                            s.begin_sync_activity();
                            s.files_received += 1;
                        }
                        push_gui_conflicts(&gui_state, &engine, &[ci]);
                    }
                    Err(e) => {
                        error!("{prefix}: large_file_end: {e}");
                        engine.abort_large_file(path);
                    }
                }
            }
            Ok(Message::Delete {
                paths,
                deleted_at_ms,
                deleter,
            }) => {
                debug!("{prefix}: Delete {} path(s)", paths.len());
                if let Err(e) = common::handle_recv_delete_with_meta(
                    &engine,
                    &paths,
                    deleted_at_ms,
                    &deleter,
                    "server",
                    &bus,
                    prefix,
                    Some(&share_id),
                ) {
                    error!("{prefix}: apply_deletes: {e}");
                }
                if paths.iter().any(|p| !engine.is_excluded(p)) {
                    if let Some(ref gs) = gui_state {
                        gs.write().begin_sync_activity();
                    }
                }
            }
            Ok(Message::Rename {
                from,
                to,
                action_ms,
            }) => {
                if engine.is_excluded(&from) || engine.is_excluded(&to) {
                    debug!("{prefix}: skipping excluded Rename {from:?} → {to:?}");
                    continue;
                }
                debug!("{prefix}: Rename {from:?} → {to:?}");
                if let Err(e) = common::handle_recv_rename(
                    &engine,
                    &from,
                    &to,
                    action_ms,
                    "server",
                    &bus,
                    prefix,
                    Some(&share_id),
                ) {
                    error!("{prefix}: apply_rename {from:?} → {to:?}: {e}");
                }
                if let Some(ref gs) = gui_state {
                    gs.write().begin_sync_activity();
                }
            }
            Err(e) => {
                let kind = e.kind();
                if kind == io::ErrorKind::ConnectionAborted
                    || kind == io::ErrorKind::UnexpectedEof
                    || kind == io::ErrorKind::BrokenPipe
                {
                    debug!("{prefix}: connection closed by server (kind={kind:?}): {e}");
                } else {
                    error!("{prefix}: server gone: {e}");
                    debug!("{prefix}: connection error kind={kind:?}, recv-loop exiting");
                }
                return;
            }
            Ok(Message::InsufficientDiskSpace {
                available_bytes,
                required_bytes,
            }) => {
                error!(
                    "{prefix}: server reports insufficient disk space — \
                     {available_bytes} B available, {required_bytes} B required; disconnecting"
                );
                return;
            }
            Ok(Message::Rejected { code, reason }) => {
                error!("{prefix}: server rejected session ({code}): {reason}");
                if code == RejectCode::ResyncRequired {
                    let mut s = status.write();
                    s.status = ClientShareStatus::Offline(
                        "Resync requires admin approval".into(),
                    );
                    s.last_error = Some(format!("Resync requires admin approval: {reason}"));
                }
                return;
            }
            Ok(Message::ChangeAcknowledgment {
                bundle_id,
                sequence_numbers,
            }) => {
                debug!(
                    "{prefix}: ChangeAcknowledgment bundle_id={} sequences={:?}",
                    bundle_id, sequence_numbers
                );
            }
            Ok(Message::ActionBatchAck { upto_seq }) => {
                if acks.send(upto_seq).is_err() {
                    debug!("{prefix}: ActionBatchAck {upto_seq} dropped (session closing)");
                }
            }
            Ok(Message::PermissionDenied { reason, paths }) => {
                handle_permission_denied_live(&engine, &status, &gui_state, &reason, &paths);
            }
            Ok(Message::AccessChanged { regions }) => {
                debug!("{prefix}: AccessChanged ({} regions)", regions.len());
                apply_access_changed_live(&engine, &status, regions);
            }
            Ok(Message::AccessRevoked { reason }) => {
                warn!("{prefix}: access revoked by server: {reason}");
                status.write().status = ClientShareStatus::Revoked;
                return;
            }
            Ok(Message::TripwireReportAck {
                client_ref,
                hold_id,
                count,
                reason,
            }) => {
                handle_tripwire_report_ack(
                    &tripwire, &status, &client_ref, hold_id, count, reason,
                );
            }
            Ok(Message::TripwireHold { hold_id, count }) => {
                warn!(
                    "{prefix}: server TripwireHold {hold_id} count={count} — backing off for admin"
                );
                tripwire.lock().waiting_inbound_hold = Some((hold_id.clone(), count));
                status.write().status = ClientShareStatus::WaitingAdmin { hold_id, count };
                return;
            }
            Ok(Message::TripwireResolved {
                hold_id,
                discard,
                paths,
                done,
            }) => {
                debug!(
                    "{prefix}: TripwireResolved hold={hold_id} discard={discard} paths={} done={done}",
                    paths.len()
                );
                handle_resolved_live(
                    &engine, &tripwire, &status, &conn, &hold_id, discard, paths, done,
                );
            }
            Ok(other) => {
                warn!("{prefix}: unexpected message in live sync phase — possible protocol issue");
                debug!("{prefix}: unexpected message variant: {other:?}");
            }
        }
    }
}

/// How often the live send loop retries outstanding client-rescan hold reports
/// so a missed live resolution is recovered without a restart.
const HOLD_REPORT_RETRY_INTERVAL: Duration = Duration::from_secs(5);

/// Live send loop (connected phase): captures periodic-rescan differences
/// into the journal and drains it, one acknowledged chunk at a time.
/// Watcher capture runs independently in the engine's capture thread.
#[allow(clippy::too_many_arguments)]
fn send_loop(
    engine: Arc<SyncEngine>,
    conn: Arc<Connection>,
    shutdown: Receiver<()>,
    acks: Receiver<u64>,
    bus: Option<Arc<MessageBus>>,
    gui_state: Option<SharedState>,
    status: SharedClientStatus,
    tripwire: Arc<Mutex<ClientTripwireState>>,
    share_id: String,
) {
    debug!("filesync send: loop started");
    let mut rescan = PendingChanges::new();
    let mut drain_count = 0u64;
    let mut last_hold_report = Instant::now();

    loop {
        match shutdown.recv_timeout(Duration::from_millis(DEBOUNCE_MS)) {
            Ok(()) | Err(RecvTimeoutError::Disconnected) => {
                debug!(
                    "filesync send: shutdown signal received after {} drain(s), exiting",
                    drain_count
                );
                break;
            }
            Err(RecvTimeoutError::Timeout) => {}
        }

        // Periodically re-announce outstanding client-rescan holds. The server
        // dedups active holds and replays resolved-undelivered ones, so this is
        // an automatic recovery path when a live resolution was missed.
        if last_hold_report.elapsed() >= HOLD_REPORT_RETRY_INTERVAL {
            last_hold_report = Instant::now();
            match send_hold_reports(&tripwire, &conn) {
                Ok(0) => {}
                Ok(n) => debug!("filesync send: re-sent {n} TripwireReport(s)"),
                Err(e) => {
                    warn!("filesync send: periodic TripwireReport failed: {e}");
                    break;
                }
            }
        }

        // Heartbeat tick: sends Ping when idle, breaks the loop on timeout so
        // the session tears down and run() reconnects + rescans.
        if let Err(e) = conn.heartbeat_maintenance() {
            if is_heartbeat_timeout(&e) {
                error!("filesync send: heartbeat timeout ({e}), tearing down session");
            } else {
                error!("filesync send: heartbeat maintenance failed ({e}), tearing down session");
            }
            break;
        }

        if let Err(e) = rescan_into_journal(
            &engine,
            &mut rescan,
            &conn,
            &share_id,
            &tripwire,
            &status,
        ) {
            error!("filesync send: rescan/journal error: {e}");
            break;
        }

        if engine.journal().is_empty() {
            continue;
        }
        drain_count += 1;
        let drained = {
            let mut send = |msg: Message| conn.send_with_heartbeat(&msg);
            let mut await_ack = |upto: u64| await_action_ack_live(&acks, &conn, upto);
            drain_action_journal(&engine, &mut send, &mut await_ack)
        };
        match drained {
            Ok(stats) => {
                if stats.settled_entries > 0 {
                    debug!(
                        "filesync send: drain #{drain_count} settled {} action(s), {} file(s) {} B, acked≤{}",
                        stats.settled_entries, stats.files_sent, stats.bytes_sent, stats.acked_upto
                    );
                    if let Some(ref gs) = gui_state {
                        let mut s = gs.write();
                        s.begin_sync_activity();
                        s.files_sent += stats.files_sent as u64;
                        s.bytes_sent += stats.bytes_sent;
                        s.transfer_done += stats.bytes_sent;
                    }
                    if let Some(ref bus) = bus {
                        bus.publish(
                            "filesync",
                            "filesync.incremental_stats",
                            serde_json::json!({
                                "node":          engine.node_id(),
                                "peer":          "server",
                                "files_changed": stats.files_sent,
                                "bytes_sent":    stats.bytes_sent,
                            }),
                        );
                    }
                }
            }
            Err(e) => {
                error!("filesync send: journal drain error: {e}");
                debug!("filesync send: drain error kind={:?}, exiting send-loop", e.kind());
                break;
            }
        }
    }
    debug!("filesync send: loop exited after {} drain(s)", drain_count);
}

/// Feed periodic full-rescan differences into the journal as user actions
/// (the watcher can miss changes; rescans observe them at scan time).
fn rescan_into_journal(
    engine: &SyncEngine,
    rescan: &mut PendingChanges,
    conn: &Connection,
    share_id: &str,
    tripwire: &Arc<Mutex<ClientTripwireState>>,
    status: &SharedClientStatus,
) -> io::Result<()> {
    rescan.periodic_rescan(engine, "filesync");
    if let Some(report) = rescan.take_scan_report() {
        if tripwire::trips(
            HoldOrigin::ClientRescan,
            report.pre_manifest_entries,
            report.deleted_paths.len() as u64,
        ) {
            let mut paths = report.deleted_paths.clone();
            paths.sort();
            paths.dedup();
            let client_ref = tripwire::client_ref(share_id, &paths);
            let mut entries: Vec<(PathBuf, Option<String>, Option<u64>)> = report
                .removed_entries
                .iter()
                .map(|(p, m)| {
                    (
                        p.clone(),
                        Some(crate::hex(&m.hash)),
                        Some(m.modified_ms),
                    )
                })
                .collect();
            for p in &paths {
                if !entries.iter().any(|(ep, _, _)| ep == p) {
                    entries.push((p.clone(), None, None));
                }
            }
            engine.record_deletes_batch(
                &entries,
                crate::ledger::now_ms(),
                engine.node_id(),
                TombstoneOrigin::Held,
            );
            let mut hold = ClientHold {
                client_ref: client_ref.clone(),
                server_hold_id: None,
                paths: paths.clone(),
                count: paths.len() as u64,
                old_entries: report.removed_entries.clone(),
            };
            {
                let mut state = tripwire.lock();
                if let Some(existing) = state
                    .holds
                    .iter_mut()
                    .find(|h| h.client_ref == client_ref)
                {
                    let prev_server = existing.server_hold_id.clone();
                    *existing = hold.clone();
                    existing.server_hold_id = prev_server;
                    hold = existing.clone();
                } else {
                    state.holds.push(hold.clone());
                }
            }
            let status_hold_id = hold.status_hold_id();
            {
                let mut st = status.write();
                st.held_paths.extend(paths.iter().cloned());
                st.held_paths.sort();
                st.held_paths.dedup();
                st.status = ClientShareStatus::WaitingAdmin {
                    hold_id: status_hold_id,
                    count: paths.len() as u64,
                };
            }
            info!(
                "filesync: live rescan tripwire held {} delete(s) (client_ref {client_ref}) — waiting for admin",
                paths.len()
            );
            conn.send(&Message::TripwireReport {
                client_ref,
                count: paths.len() as u64,
                sample: tripwire::sample_of(&paths),
            })?;
        }
    }
    if rescan.changes.is_empty() && rescan.ready.is_empty() && rescan.deletes.is_empty() {
        return Ok(());
    }
    let now = crate::ledger::now_ms();
    for p in rescan.changes.drain().chain(rescan.ready.drain()) {
        if engine.is_suppressed(&p)
            || engine.is_excluded(&p)
            || !engine.can_write(&p)
            || engine.is_path_held(&p)
        {
            continue;
        }
        let base = engine.current_base_hash(&p);
        if let Err(e) = engine.journal().upsert(p.clone(), now, base) {
            error!("filesync send: journal append for {p:?} failed: {e}");
        }
    }
    for p in rescan.deletes.drain() {
        if engine.is_delete_suppressed(&p)
            || engine.is_excluded(&p)
            || !engine.can_write(&p)
            || engine.is_path_held(&p)
        {
            continue;
        }
        engine.clear_synced_prefix(&p);
        if let Err(e) = engine.journal().delete(p.clone(), now) {
            error!("filesync send: journal append for {p:?} failed: {e}");
        }
    }
    Ok(())
}

/// Entries per drain chunk; each chunk ends with one `ActionBatchEnd`.
const DRAIN_CHUNK_MAX_ENTRIES: usize = 256;
/// Bounded pipeline between the file reader threads and the sender.
const DRAIN_PIPELINE_DEPTH: usize = 128;

/// Result of one action-journal drain pass.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DrainStats {
    /// Journal entries settled: acknowledged by the peer, or resolved locally.
    pub settled_entries: usize,
    /// Highest sequence number acknowledged in this pass (0 when none).
    pub acked_upto: u64,
    /// Files streamed to the peer.
    pub files_sent: usize,
    /// Bytes streamed to the peer, from file sizes at drain time.
    pub bytes_sent: u64,
    /// The pass stopped at a file still being written; retry later.
    pub stopped_unstable: bool,
}

enum Wire {
    Upsert {
        path: PathBuf,
        action_ms: u64,
        size: u64,
        base_hash: Option<[u8; 32]>,
    },
    Rename {
        from: PathBuf,
        to: PathBuf,
        action_ms: u64,
    },
    Delete {
        path: PathBuf,
        action_ms: u64,
    },
}

enum Decision {
    Send(Wire),
    Settled,
    Stop,
}

/// Deliver the action journal to the peer in acknowledged chunks.
///
/// Each entry is first admitted against the local (merged) ledger: a create
/// or modify, or a rename target, covered by a strictly newer tombstone is
/// rejected here (the local copy moves to trash, as the peer would do), and
/// an accepted action is recorded as a live action at its own stamp. Accepted
/// entries are sent in journal order, then `ActionBatchEnd{upto}` closes the
/// chunk. `await_ack(upto)` returns the peer's contiguous-applied prefix for
/// the chunk (which may be less than `upto` when the peer failed to apply
/// something mid-chunk); only entries at or below that prefix are removed
/// from the journal, and a short ack stops the pass so the remainder is
/// redelivered on the next pass starting at `last_ok + 1`. A file still being
/// written stops the pass; it is retried on the next pass.
///
/// `send` and `await_ack` abstract the transport (handshake or live loop).
pub fn drain_action_journal(
    engine: &Arc<SyncEngine>,
    send: &mut dyn FnMut(Message) -> io::Result<()>,
    await_ack: &mut dyn FnMut(u64) -> io::Result<u64>,
) -> io::Result<DrainStats> {
    let journal = engine.journal().clone();
    let pending = journal.snapshot();
    let node = engine.node_id().to_string();
    let mut stats = DrainStats::default();
    let mut i = 0usize;

    // Excluded entries at the front are settled locally without any wire
    // action (no bundle/rename/delete/ack round-trip).
    while i < pending.len() && entry_is_excluded(engine, &pending[i]) {
        journal.ack(pending[i].seq)?;
        stats.settled_entries += 1;
        i += 1;
    }

    while i < pending.len() {
        let chunk_start = i;
        // At most DRAIN_CHUNK_MAX_ENTRIES wires per chunk.
        let mut wires: Vec<Wire> = Vec::with_capacity(DRAIN_CHUNK_MAX_ENTRIES);
        let mut count = 0usize;
        let mut bytes = 0u64;
        let mut upto: Option<u64> = None;
        let mut stop = false;

        while i < pending.len() && count < DRAIN_CHUNK_MAX_ENTRIES {
            let entry = &pending[i];
            let size = match entry.op {
                JournalOp::Upsert => engine.file_size(&entry.path).unwrap_or(0),
                _ => 0,
            };
            if count > 0 && bytes + size > BUNDLE_MAX_BYTES as u64 {
                break;
            }
            match decide(engine, &node, entry, size) {
                Decision::Send(wire) => wires.push(wire),
                Decision::Settled => {}
                Decision::Stop => {
                    stop = true;
                    break;
                }
            }
            count += 1;
            bytes += size;
            upto = Some(entry.seq);
            i += 1;
        }

        if let Some(upto) = upto {
            // `wires` is moved below; its length bounds both collections.
            let wire_count = wires.len();
            let mut run: Vec<PathBuf> = Vec::with_capacity(wire_count);
            let mut stamps: HashMap<PathBuf, u64> = HashMap::with_capacity(wire_count);
            let mut bases: HashMap<PathBuf, Option<[u8; 32]>> =
                HashMap::with_capacity(wire_count);
            for wire in wires {
                match wire {
                    Wire::Upsert {
                        path,
                        action_ms,
                        size,
                        base_hash,
                    } => {
                        stats.files_sent += 1;
                        stats.bytes_sent += size;
                        stamps.insert(path.clone(), action_ms);
                        bases.insert(path.clone(), base_hash);
                        run.push(path);
                    }
                    Wire::Rename {
                        from,
                        to,
                        action_ms,
                    } => {
                        stream_upserts(engine, &run, &stamps, &bases, send)?;
                        run.clear();
                        stamps.clear();
                        bases.clear();
                        engine.clear_synced_prefixes(&[from.clone(), to.clone()]);
                        send(Message::Rename {
                            from,
                            to,
                            action_ms,
                        })?;
                    }
                    Wire::Delete { path, action_ms } => {
                        stream_upserts(engine, &run, &stamps, &bases, send)?;
                        run.clear();
                        stamps.clear();
                        bases.clear();
                        send(Message::Delete {
                            paths: vec![path.clone()],
                            deleted_at_ms: action_ms,
                            deleter: node.clone(),
                        })?;
                        engine.clear_synced_prefix(&path);
                    }
                }
            }
            stream_upserts(engine, &run, &stamps, &bases, send)?;
            engine.flush_ledger();
            send(Message::ActionBatchEnd { upto_seq: upto })?;
            // The peer acks only its contiguous-applied prefix, which may be
            // short of `upto` (a mid-chunk apply failure or missing chunks).
            // Never delete past it: unacked entries stay journalled and are
            // redelivered on the next pass. Clamp defensively: the ack must
            // not cover entries beyond this chunk.
            let acked = await_ack(upto)?.min(upto);
            journal.ack(acked)?;
            let settled = pending[chunk_start..i]
                .iter()
                .filter(|e| e.seq <= acked)
                .count();
            stats.settled_entries += settled;
            stats.acked_upto = stats.acked_upto.max(acked);
            if acked < upto {
                debug!(
                    "filesync: partial ActionBatchAck {acked} for chunk ≤{upto} — \
                     {unacked} entr(ies) stay journalled for redelivery",
                    unacked = count - settled,
                );
                break;
            }
        }

        if stop {
            stats.stopped_unstable = true;
            break;
        }
    }
    Ok(stats)
}

fn entry_is_excluded(engine: &Arc<SyncEngine>, entry: &JournalEntry) -> bool {
    engine.is_excluded(&entry.path)
        || matches!(&entry.op, JournalOp::Rename { to } if engine.is_excluded(to))
}

/// Admission and local bookkeeping for one journal entry (see
/// [`drain_action_journal`]).
fn decide(engine: &Arc<SyncEngine>, node: &str, entry: &JournalEntry, size: u64) -> Decision {
    // Entries captured before a path became excluded are settled locally and
    // never relayed, even if the journal still holds them.
    if entry_is_excluded(engine, entry) {
        return Decision::Settled;
    }
    match &entry.op {
        JournalOp::Upsert => {
            if !engine.can_write(&entry.path) || engine.is_path_held(&entry.path) {
                return Decision::Settled;
            }
            if !engine.path_exists(&entry.path) {
                // Gone before delivery; a delete entry carries the removal.
                return Decision::Settled;
            }
            if !engine.is_file_stable(&entry.path) {
                return Decision::Stop;
            }
            if let Some(tomb) = engine.tombstone_beating(&entry.path, entry.action_ms) {
                warn!(
                    "filesync: local {:?} is older than tombstone @{} by {} — moving local copy to trash",
                    entry.path, tomb.deleted_at_ms, tomb.deleter_node
                );
                if let Err(e) =
                    engine.apply_deletes(&[entry.path.clone()], tomb.deleted_at_ms, &tomb.deleter_node)
                {
                    warn!("filesync: rejecting {:?}: {e}", entry.path);
                }
                return Decision::Settled;
            }
            engine.stage_live_action(&entry.path, entry.action_ms);
            Decision::Send(Wire::Upsert {
                path: entry.path.clone(),
                action_ms: entry.action_ms,
                size,
                base_hash: entry.base_hash,
            })
        }
        JournalOp::Rename { to } => {
            if !engine.can_write(&entry.path)
                || !engine.can_write(to)
                || engine.is_path_held(&entry.path)
                || engine.is_path_held(to)
            {
                return Decision::Settled;
            }
            if let Some(tomb) = engine.tombstone_beating(to, entry.action_ms) {
                warn!(
                    "filesync: rename target {:?} is covered by tombstone @{} by {} — deleting {:?}",
                    to, tomb.deleted_at_ms, tomb.deleter_node, entry.path
                );
                if let Err(e) =
                    engine.apply_deletes(&[to.clone()], tomb.deleted_at_ms, &tomb.deleter_node)
                {
                    warn!("filesync: rejecting rename target {to:?}: {e}");
                }
                if engine.path_exists(&entry.path) {
                    // Source was recreated locally since the rename: keep it.
                    return Decision::Settled;
                }
                if let Err(e) = engine.apply_deletes(&[entry.path.clone()], entry.action_ms, node) {
                    warn!("filesync: deleting rename source {:?}: {e}", entry.path);
                }
                return Decision::Send(Wire::Delete {
                    path: entry.path.clone(),
                    action_ms: entry.action_ms,
                });
            }
            engine.stage_live_action(to, entry.action_ms);
            Decision::Send(Wire::Rename {
                from: entry.path.clone(),
                to: to.clone(),
                action_ms: entry.action_ms,
            })
        }
        JournalOp::Delete => {
            if !engine.can_write(&entry.path) || engine.is_path_held(&entry.path) {
                return Decision::Settled;
            }
            if engine.path_exists(&entry.path) {
                // Recreated locally since the delete (a later upsert was not
                // captured, e.g. a remote apply): keep the content.
                return Decision::Settled;
            }
            engine.stage_delete(entry.path.clone(), entry.action_ms);
            Decision::Send(Wire::Delete {
                path: entry.path.clone(),
                action_ms: entry.action_ms,
            })
        }
    }
}

/// Stream a run of consecutive upserts through the bundler (preserving
/// order) and hand each message to `send` as it is produced.
fn stream_upserts(
    engine: &Arc<SyncEngine>,
    paths: &[PathBuf],
    stamps: &HashMap<PathBuf, u64>,
    bases: &HashMap<PathBuf, Option<[u8; 32]>>,
    send: &mut dyn FnMut(Message) -> io::Result<()>,
) -> io::Result<()> {
    if paths.is_empty() {
        return Ok(());
    }
    let (tx, rx) = bounded::<Message>(DRAIN_PIPELINE_DEPTH);
    let base_map = bases.clone();
    let sent = thread::scope(|s| -> io::Result<Vec<(PathBuf, [u8; 32])>> {
        let mut sent = Vec::new();
        s.spawn(move || {
            let stamp = |rel: &Path, _mtime: u64| stamps.get(rel).copied();
            let base = move |rel: &Path| base_map.get(rel).copied().flatten();
            bundler::stream_messages(engine.root(), paths, &tx, None, &stamp, &base);
        });
        for msg in rx {
            send(msg.clone())?;
            match &msg {
                Message::Bundle(bundle) => {
                    for fd in &bundle.files {
                        if !fd.metadata.is_dir {
                            sent.push((fd.metadata.rel_path.clone(), fd.metadata.hash));
                        }
                    }
                }
                Message::LargeFileStart { metadata, .. } => {
                    sent.push((metadata.rel_path.clone(), metadata.hash));
                }
                _ => {}
            }
        }
        Ok(sent)
    })?;
    engine.note_synced_batch(sent);
    Ok(())
}

/// Wait (handshake phase) for the `ActionBatchAck` closing `upto` and
/// return the peer's contiguous-applied prefix, which may be short of `upto`
/// when the peer failed to apply something mid-chunk. The caller keeps every
/// entry above the prefix journalled for redelivery.
fn await_action_ack(
    conn: &Connection,
    upto: u64,
    engine: &Arc<SyncEngine>,
    status: &SharedClientStatus,
    gui_state: &Option<SharedState>,
    tripwire: &Arc<Mutex<ClientTripwireState>>,
) -> io::Result<u64> {
    loop {
        match recv_with_heartbeat(conn)? {
            Message::ActionBatchAck { upto_seq } => {
                if upto_seq < upto {
                    debug!("filesync: partial ActionBatchAck {upto_seq} while awaiting {upto}");
                }
                return Ok(upto_seq);
            }
            Message::PermissionDenied { reason, paths } => {
                handle_permission_denied_live(engine, status, gui_state, &reason, &paths);
            }
            Message::AccessChanged { regions } => {
                debug!(
                    "filesync: AccessChanged ({} regions) while awaiting ack",
                    regions.len()
                );
                apply_access_changed_live(engine, status, regions);
            }
            Message::AccessRevoked { reason } => {
                status.write().status = ClientShareStatus::Revoked;
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("access_revoked: {reason}"),
                ));
            }
            Message::TripwireReportAck {
                client_ref,
                hold_id,
                count,
                reason,
            } => {
                handle_tripwire_report_ack(
                    tripwire, status, &client_ref, hold_id, count, reason,
                );
            }
            Message::TripwireHold { hold_id, count } => {
                tripwire.lock().waiting_inbound_hold = Some((hold_id.clone(), count));
                status.write().status = ClientShareStatus::WaitingAdmin {
                    hold_id: hold_id.clone(),
                    count,
                };
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    format!("tripwire_hold: {hold_id} count={count}"),
                ));
            }
            Message::TripwireResolved {
                hold_id,
                discard,
                paths,
                done,
            } => {
                handle_resolved_live(
                    engine, tripwire, status, conn, &hold_id, discard, paths, done,
                );
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    format!("tripwire_resync: {hold_id} done={done}"),
                ));
            }
            Message::Rejected { code, reason } => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    reject_error_text(code, &reason),
                ));
            }
            other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("filesync: expected ActionBatchAck, got {other:?}"),
                ));
            }
        }
    }
}

/// Wait (live phase) for the ack closing `upto`, keeping heartbeats alive.
/// Returns the peer's contiguous-applied prefix (possibly short of `upto`).
fn await_action_ack_live(
    acks: &Receiver<u64>,
    conn: &Connection,
    upto: u64,
) -> io::Result<u64> {
    loop {
        match acks.recv_timeout(Duration::from_secs(HEARTBEAT_POLL_SECS)) {
            Ok(got) => {
                if got < upto {
                    debug!("filesync send: partial ActionBatchAck {got} while awaiting {upto}");
                }
                return Ok(got);
            }
            Err(RecvTimeoutError::Timeout) => conn.heartbeat_maintenance()?,
            Err(RecvTimeoutError::Disconnected) => {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "filesync: connection closed while awaiting journal ack",
                ));
            }
        }
    }
}

/// Paths the peer still lists but our merged ledger marks deleted (tombstone
/// newer than the peer's copy): the peer missed the delete while offline.
/// Returns `(path, deleted_at_ms, deleter)` so the original stamp survives.
fn compute_deletes_to_push(
    local: &Manifest,
    remote: &Manifest,
    ledger: &DeletionLedger,
) -> Vec<(PathBuf, u64, String)> {
    // At most one entry per tombstone.
    let mut out: Vec<(PathBuf, u64, String)> = Vec::with_capacity(ledger.len());
    // `iter()` hides Held tombstones so held deletes are never pushed.
    for (path, tomb) in ledger.iter() {
        if local.files.contains_key(path) {
            continue;
        }
        if let Some(peer_meta) = remote.files.get(path) {
            if tomb.deleted_at_ms > peer_meta.modified_ms {
                out.push((path.clone(), tomb.deleted_at_ms, tomb.deleter_node.clone()));
            }
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn flush_to_server(
    engine: &Arc<SyncEngine>,
    conn: &Arc<Connection>,
    pending: &mut PendingChanges,
    bus: &Option<Arc<MessageBus>>,
    gui_state: &Option<SharedState>,
) -> io::Result<()> {
    // Local live actions become live-action records before anything is sent,
    // so the wire carries a stamp newer than any tombstone the server may
    // hold (mirrors server `flush_local_changes`; single batch stamp).
    let rename_at = crate::ledger::now_ms();
    let renames: Vec<(PathBuf, PathBuf)> = pending
        .take_renames()
        .into_iter()
        .filter(|(from, to)| !engine.is_excluded(from) && !engine.is_excluded(to))
        .collect();
    let mut actions = pending.take_live();
    actions.retain(|(path, _)| !engine.is_excluded(path));
    actions.extend(renames.iter().map(|(_, to)| (to.clone(), rename_at)));
    engine.record_live_actions(&actions);

    if !renames.is_empty() {
        debug!("filesync send: flushing {} rename(s)", renames.len());
    }
    for (from, to) in renames {
        info!("filesync send: rename {from:?} → {to:?}");
        // Heartbeat-aware: rename flushes can be bulk on catch-up.
        conn.send_with_heartbeat(&Message::Rename {
            from: from.clone(),
            to: to.clone(),
            action_ms: rename_at,
        })?;
        engine.clear_synced_prefixes(&[from.clone(), to.clone()]);
        if let Some(ref gs) = gui_state {
            gs.write().begin_sync_activity();
        }
        if let Some(ref bus) = bus {
            bus.publish(
                "filesync",
                "filesync.file_renamed",
                serde_json::json!({
                    "from": from,
                    "to":   to,
                    "node": engine.node_id(),
                    "peer": "server",
                }),
            );
        }
    }

    let ready: Vec<PathBuf> = pending
        .take_ready()
        .into_iter()
        .filter(|p| !engine.is_excluded(p))
        .collect();
    if !ready.is_empty() {
        debug!("filesync send: flushing {} ready path(s)", ready.len());
        send_paths_to_server(engine, conn, bus, gui_state, ready)?;
    }

    let stable: Vec<PathBuf> = pending
        .take_stable_changes(engine)
        .into_iter()
        .filter(|p| !engine.is_excluded(p))
        .collect();
    if !stable.is_empty() {
        debug!(
            "filesync send: flushing {} stable-change path(s)",
            stable.len()
        );
        send_paths_to_server(engine, conn, bus, gui_state, stable)?;
    }

    let (paths, mut delete_count, deleted_at_ms) = pending.take_deletes_with_engine(engine);
    let paths: Vec<PathBuf> = paths
        .into_iter()
        .filter(|p| !engine.is_excluded(p))
        .collect();
    delete_count = delete_count.min(paths.len());
    if !paths.is_empty() {
        debug!(
            "filesync send: flushing {} delete path(s) ({} pre-expansion)",
            paths.len(),
            delete_count
        );
        // Reuse the single batch stamp from take_deletes_with_engine so
        // the ledger tombstone and the wire Delete share one timestamp
        // (no second now_ms() re-stamp); deleter is this node.
        // Heartbeat-aware: delete flushes can be bulk on catch-up.
        conn.send_with_heartbeat(&Message::Delete {
            paths,
            deleted_at_ms,
            deleter: engine.node_id().to_string(),
        })?;
        if let Some(ref gs) = gui_state {
            gs.write().begin_sync_activity();
        }

        if let Some(ref bus) = bus {
            bus.publish(
                "filesync",
                "filesync.incremental_stats",
                serde_json::json!({
                    "node":          engine.node_id(),
                    "peer":          "server",
                    "files_deleted": delete_count,
                }),
            );
        }
    }

    Ok(())
}

fn send_paths_to_server(
    engine: &Arc<SyncEngine>,
    conn: &Arc<Connection>,
    bus: &Option<Arc<MessageBus>>,
    gui_state: &Option<SharedState>,
    paths: Vec<PathBuf>,
) -> io::Result<()> {
    // Outgoing resurrection guard: drop paths whose local version loses
    // to a covering tombstone (same policy as filter_resurrected, applied
    // live before streaming). Paths without a manifest entry pass through
    // (no mtime to compare); legitimate recreates (local mtime strictly
    // newer) pass through.
    let manifest = engine.get_manifest();
    let mut vetoed = 0usize;
    let paths: Vec<PathBuf> = paths
        .into_iter()
        .filter(|p| !engine.is_excluded(p))
        .filter(|p| {
            match manifest.files.get(p) {
                Some(meta)
                    if engine
                        .covering_tombstone_veto(p, meta.modified_ms)
                        .is_some() =>
                {
                    log::warn!(
                        "filesync send: vetoing {p:?} (covering tombstone beats local mtime {})",
                        meta.modified_ms,
                    );
                    vetoed += 1;
                    false
                }
                _ => true,
            }
        })
        .collect();
    if paths.is_empty() {
        if vetoed > 0 {
            log::debug!("filesync send: all {} path(s) vetoed by tombstones", vetoed);
        }
        return Ok(());
    }
    let files_count = paths
        .iter()
        .filter(|p| manifest.files.get(*p).map(|m| !m.is_dir).unwrap_or(true))
        .count();
    let bytes_sent: u64 = paths
        .iter()
        .filter_map(|p| manifest.files.get(p))
        .map(|m| m.size)
        .sum();

    debug!(
        "filesync send: send_paths — {} path(s): {} file(s) {} B",
        paths.len(),
        files_count,
        bytes_sent
    );
    if let Some(ref gs) = gui_state {
        gs.write().begin_sync_activity();
    }
    // `engine.send_paths` is heartbeat-aware (bulk-safe on slow links).
    engine.send_paths(&paths, conn)?;
    debug!(
        "filesync send: send_paths complete — {} file(s) {} B",
        files_count, bytes_sent
    );
    if let Some(ref gs) = gui_state {
        let mut s = gs.write();
        s.begin_sync_activity();
        s.files_sent += files_count as u64;
        s.bytes_sent += bytes_sent;
        s.transfer_done += bytes_sent;
    }

    if files_count > 0 {
        if let Some(ref bus) = bus {
            bus.publish(
                "filesync",
                "filesync.incremental_stats",
                serde_json::json!({
                    "node":          engine.node_id(),
                    "peer":          "server",
                    "files_changed": files_count,
                    "bytes_sent":    bytes_sent,
                }),
            );
        }
    }
    Ok(())
}

fn push_gui_conflicts(
    gui_state: &Option<SharedState>,
    engine: &SyncEngine,
    conflicts: &[ConflictInfo],
) {
    if conflicts.is_empty() {
        return;
    }
    let Some(gs) = gui_state else { return };

    let root = engine.root();
    let mut s = gs.write();
    for ci in conflicts {
        let filename = ci
            .original_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| ci.original_path.to_string_lossy().into_owned());
        let parent = ci
            .original_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty());
        let folder_path = match parent {
            Some(p) => {
                let mut folder = root.to_path_buf();
                folder.extend(p.components());
                folder.to_string_lossy().into_owned()
            }
            None => root.to_string_lossy().into_owned(),
        };
        let remote_modified = format_modified_safe(engine, &ci.original_path);
        let local_modified = format_modified_safe(engine, &ci.conflict_copy_path);

        s.push_conflict(
            filename,
            folder_path,
            local_modified,
            remote_modified,
            ConflictKind::BothModified,
        );
        s.log_event(format!(
            "Conflict detected: {:?} (local copy saved as {:?})",
            ci.original_path, ci.conflict_copy_path
        ));
    }
}

fn format_modified_safe(engine: &SyncEngine, rel: &Path) -> String {
    use bytehive_core::safefs::{RelPath, SafeRoot};
    let rp = match RelPath::new(rel) {
        Ok(r) => r,
        Err(_) => return "unknown".to_string(),
    };
    let safe = match SafeRoot::open(engine.root()) {
        Ok(s) => s,
        Err(_) => return "unknown".to_string(),
    };
    match safe.metadata(&rp) {
        Ok(Some(m)) if m.mtime_s >= 0 => format_unix_secs(m.mtime_s as u64),
        _ => "unknown".to_string(),
    }
}

pub fn format_unix_secs(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };

    format!("{y:04}-{m:02}-{d:02} {hour:02}:{minute:02}")
}

#[cfg(test)]
#[path = "../tests/unit/unit_test_client.rs"]
mod tests;

#[cfg(test)]
#[path = "../tests/unit/unit_test_client_session.rs"]
mod session_tests;

#[cfg(test)]
#[path = "../tests/unit/unit_test_client_timing.rs"]
mod timing_tests;

#[cfg(test)]
#[path = "../tests/unit/unit_test_client_tripwire.rs"]
mod tripwire_tests;

