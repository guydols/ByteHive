use crate::acl::*;
use crate::bundler;
use crate::cert_fingerprint;
use crate::common::{self, LargeFileEndOutcome, PendingChanges};
use crate::known_hosts::{ClientStatus, KnownClients};
use crate::ledger::{now_ms, DeletionLedger, TombstoneOrigin};
use crate::manifest;
use crate::protocol::*;
use crate::sync_engine::{ScanTripwireReport, SyncEngine};
use crate::tripwire::{
    chunk_paths, hold_id, sample_of, trips, HoldDecision, HoldOrigin, HoldRecord, HoldRegistry,
};
use crate::transport::{Connection, Frame, HEARTBEAT_POLL_SECS};
use crate::watcher::{self, FsEvent};

use bytehive_core::config::{FrameworkConfig, ShareDef};
use bytehive_core::shares::{Role, ShareId, ShareStore};
use bytehive_core::users::{AuthContext, AuthMethod, UserStore};
use bytehive_core::MessageBus;
use crossbeam_channel::{bounded, Receiver, RecvTimeoutError, Sender, TrySendError};
use log::{debug, error, info, warn};
use parking_lot::{Mutex, RwLock};
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

pub use crate::protocol::PRE_BIND_TIMEOUT_SECS;

/// Per-share server engines, keyed by share id.
pub type ShareRegistry = HashMap<ShareId, Arc<SyncEngine>>;

/// Share id used by [`Server::new_single_share`] (test/convenience helper).
pub const SINGLE_SHARE_ID: &str = "s1";

struct Peer {
    broadcast_tx: Sender<Option<Frame>>,
    conn: Arc<Connection>,
    #[allow(dead_code)]
    fingerprint: String,
    access: Arc<RwLock<AccessView>>,
}

struct ShareRuntime {
    stop: Arc<AtomicBool>,
    watcher: Option<thread::JoinHandle<()>>,
    broadcaster: Option<thread::JoinHandle<()>>,
    _fs_tx: Sender<FsEvent>,
}

#[derive(Clone)]
struct Shared {
    registry: Arc<RwLock<ShareRegistry>>,
    shares: Arc<ShareStore>,
    user_store: Arc<UserStore>,
    node_id: String,
    bus: Option<Arc<MessageBus>>,
    known_clients: Arc<Mutex<KnownClients>>,
    peers: Arc<RwLock<HashMap<ShareId, HashMap<String, Peer>>>>,
    sent_bundles: Arc<RwLock<HashMap<u64, BundleTracking>>>,
    holds: Arc<Mutex<HoldRegistry>>,
}

pub struct Server {
    shared: Shared,
    bind_addr: String,
    stopped: Arc<AtomicBool>,
    active_conns: Arc<RwLock<Vec<Arc<Connection>>>>,
    tls_config: Arc<rustls::ServerConfig>,
    runtimes: Arc<Mutex<HashMap<ShareId, ShareRuntime>>>,
    bind_timeout: Duration,
}

#[derive(Debug, Clone)]
struct BundleTracking {
    bundle_id: u64,
    sequence_numbers: Vec<u64>,
    sent_time: Instant,
    acknowledged_by: HashSet<String>,
}

impl BundleTracking {
    fn new(bundle_id: u64, sequence_numbers: Vec<u64>) -> Self {
        Self {
            bundle_id,
            sequence_numbers,
            sent_time: Instant::now(),
            acknowledged_by: HashSet::new(),
        }
    }

    fn record_acknowledgment(&mut self, client_id: &str) {
        self.acknowledged_by.insert(client_id.to_string());
    }
}


fn check_scan_report_shared(
    shared: &Shared,
    share_id: &str,
    report: &ScanTripwireReport,
) -> Option<HoldRecord> {
    if !trips(
        HoldOrigin::ServerRescan,
        report.pre_manifest_entries,
        report.deleted_paths.len() as u64,
    ) {
        return None;
    }
    let engine = shared.registry.read().get(share_id).cloned()?;
    let stamp = now_ms();
    let entries: Vec<(PathBuf, Option<String>, Option<u64>)> = if report.removed_entries.is_empty() {
        report
            .deleted_paths
            .iter()
            .map(|p| (p.clone(), None, None))
            .collect()
    } else {
        report
            .removed_entries
            .iter()
            .map(|(p, m)| (p.clone(), Some(crate::hex(&m.hash)), Some(m.modified_ms)))
            .collect()
    };
    engine.record_deletes_batch(&entries, stamp, engine.node_id(), TombstoneOrigin::Held);
    let count = report.deleted_paths.len() as u64;
    let sample = sample_of(&report.deleted_paths);
    let mut reg = shared.holds.lock();
    let rec = reg
        .register(
            share_id,
            HoldOrigin::ServerRescan,
            report.deleted_paths.clone(),
            count,
            sample,
            None,
            Some(engine.node_id().to_string()),
            None,
        )
        .clone();
    Some(rec)
}

fn resolved_messages(rec: &HoldRecord, decision: HoldDecision) -> Vec<Message> {
    match decision {
        HoldDecision::Confirm => vec![Message::TripwireResolved {
            hold_id: rec.hold_id.clone(),
            discard: false,
            paths: Vec::new(),
            done: true,
        }],
        HoldDecision::Discard => {
            let chunks = chunk_paths(&rec.paths);
            let n = chunks.len();
            chunks
                .into_iter()
                .enumerate()
                .map(|(i, paths)| Message::TripwireResolved {
                    hold_id: rec.hold_id.clone(),
                    discard: true,
                    paths,
                    done: i + 1 == n,
                })
                .collect()
        }
    }
}

fn send_resolved_direct(
    conn: &Connection,
    rec: &HoldRecord,
    decision: HoldDecision,
) -> io::Result<()> {
    for msg in resolved_messages(rec, decision) {
        conn.send(&msg)?;
    }
    Ok(())
}

/// Handle a client `TripwireReport` on `conn`: register (or re-detect) the
/// client-rescan hold, or replay an existing admin resolution.
#[allow(clippy::too_many_arguments)]
fn handle_tripwire_report(
    shared: &Shared,
    share_id: &str,
    fingerprint: &str,
    conn: &Connection,
    hold_id: String,
    count: u64,
    sample: Vec<PathBuf>,
) -> io::Result<()> {
    if hold_id.trim().is_empty() {
        warn!("filesync: ignoring TripwireReport with empty hold_id from {fingerprint}");
        return Ok(());
    }
    let existing = shared.holds.lock().get(&hold_id).cloned();
    if let Some(rec) = existing {
        if let Some(dec) = rec.resolution {
            debug!(
                "filesync: TripwireReport for already-resolved hold {hold_id} ({origin}) — replaying {dec:?}",
                origin = rec.origin
            );
            send_resolved_direct(conn, &rec, dec)?;
            return Ok(());
        }
    }
    let (node_id, bound_user) = {
        let kc = shared.known_clients.lock();
        let c = kc.get(fingerprint);
        (
            c.map(|c| c.node_id.clone()).filter(|s| !s.is_empty()),
            c.and_then(|c| c.bound_user.clone()),
        )
    };
    let mut reg = shared.holds.lock();
    let rec = reg.register_with_id(
        &hold_id,
        share_id,
        HoldOrigin::ClientRescan,
        sample.clone(),
        count,
        sample,
        Some(fingerprint.to_string()),
        node_id,
        bound_user,
    );
    debug!(
        "filesync: registered client-rescan hold {} on share {share_id} (count={}, paths={})",
        rec.hold_id,
        rec.count,
        rec.paths.len()
    );
    Ok(())
}

struct ConnGuard {
    conn: Arc<Connection>,
    active_conns: Arc<RwLock<Vec<Arc<Connection>>>>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.active_conns
            .write()
            .retain(|c| !Arc::ptr_eq(c, &self.conn));
    }
}

struct BoundState {
    share_id: ShareId,
    engine: Arc<SyncEngine>,
    access: Arc<RwLock<AccessView>>,
}

#[derive(Debug, Clone, Copy, Default)]
struct Applied {
    ok: bool,
    files: usize,
    bytes: u64,
}

impl Applied {
    fn ok() -> Self {
        Self {
            ok: true,
            files: 0,
            bytes: 0,
        }
    }
    fn failed() -> Self {
        Self {
            ok: false,
            files: 0,
            bytes: 0,
        }
    }
}

impl Server {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        registry: Arc<RwLock<ShareRegistry>>,
        shares: Arc<ShareStore>,
        user_store: Arc<UserStore>,
        node_id: String,
        bind_addr: String,
        bus: Arc<MessageBus>,
        known_clients: Arc<Mutex<KnownClients>>,
        tls_config: Arc<rustls::ServerConfig>,
    ) -> Self {
        Self {
            shared: Shared {
                registry,
                shares,
                user_store,
                node_id,
                bus: Some(bus),
                known_clients,
                peers: Arc::new(RwLock::new(HashMap::new())),
                sent_bundles: Arc::new(RwLock::new(HashMap::new())),
                holds: Arc::new(Mutex::new(HoldRegistry::new())),
            },
            bind_addr,
            stopped: Arc::new(AtomicBool::new(false)),
            active_conns: Arc::new(RwLock::new(Vec::new())),
            tls_config,
            runtimes: Arc::new(Mutex::new(HashMap::new())),
            bind_timeout: Duration::from_secs(PRE_BIND_TIMEOUT_SECS),
        }
    }

    /// Convenience wrapper for tests/standalone single-share servers: builds
    /// a one-share `ShareStore` (id [`SINGLE_SHARE_ID`], owner `admin`) around
    /// `engine`, enforces the matching share marker id on the engine and
    /// returns a regular multi-share `Server`.
    pub fn new_single_share(
        engine: Arc<SyncEngine>,
        bind_addr: String,
        bus: Arc<MessageBus>,
        known_clients: Arc<Mutex<KnownClients>>,
        tls_config: Arc<rustls::ServerConfig>,
    ) -> Self {
        let id = SINGLE_SHARE_ID.to_string();
        engine.set_expected_share_id(&id);
        let node_id = engine.node_id().to_string();
        let shares = ShareStore::from_config(
            &FrameworkConfig {
                shares: vec![ShareDef {
                    id: id.clone(),
                    name: id.clone(),
                    path: engine.root().to_string_lossy().into_owned(),
                    owner: "admin".into(),
                }],
                ..Default::default()
            },
            None,
        );
        let mut map = HashMap::new();
        map.insert(id, engine);
        Self::new(
            Arc::new(RwLock::new(map)),
            shares,
            UserStore::empty(),
            node_id,
            bind_addr,
            bus,
            known_clients,
            tls_config,
        )
    }

    /// Override the pre-ShareBind timeout (default 15 s). Mainly for tests.
    pub fn with_bind_timeout(mut self, timeout: Duration) -> Self {
        self.bind_timeout = timeout;
        self
    }

    pub fn registry(&self) -> Arc<RwLock<ShareRegistry>> {
        Arc::clone(&self.shared.registry)
    }

    pub fn holds_handle(&self) -> Arc<Mutex<HoldRegistry>> {
        Arc::clone(&self.shared.holds)
    }

    pub fn connected_peers(&self, share_id: &str) -> usize {
        self.shared
            .peers
            .read()
            .get(share_id)
            .map(|b| b.len())
            .unwrap_or(0)
    }

    pub fn list_holds(&self, share_id: &str) -> Vec<HoldRecord> {
        self.shared
            .holds
            .lock()
            .list(share_id)
            .into_iter()
            .cloned()
            .collect()
    }

    /// Check a finished scan report for the server-rescan tripwire. On trip,
    /// tombstones are recorded locally with origin `Held` (excluded from
    /// ledger export and delete propagation) and an in-memory hold is
    /// registered. Callers must drop held deletes from pending broadcasts.
    pub fn check_scan_report(
        &self,
        share_id: &str,
        report: &ScanTripwireReport,
    ) -> Option<HoldRecord> {
        check_scan_report_shared(&self.shared, share_id, report)
    }

    /// Admin resolution of a hold. Semantics per origin:
    /// * server-rescan: Confirm releases held tombstones + broadcasts deletes;
    ///   Discard forgets ledger tombstones (clients re-upload on normal sync).
    /// * client-rescan: Confirm sends `TripwireResolved{discard:false,done}`;
    ///   Discard sends `TripwireResolved{discard:true,paths}` chunks of 500.
    /// * inbound-ledger: Confirm merges/propagates held entries + delete
    ///   actions; Discard drops them and sends chunked `TripwireResolved`.
    pub fn resolve_hold(
        &self,
        share_id: &str,
        hold_id: &str,
        decision: HoldDecision,
    ) -> Result<HoldRecord, String> {
        let rec = {
            let mut reg = self.shared.holds.lock();
            let Some(existing) = reg.get(hold_id) else {
                return Err(format!("no hold {hold_id}"));
            };
            if existing.share_id != share_id {
                return Err(format!("hold {hold_id} does not belong to share {share_id}"));
            }
            if existing.resolution.is_some() {
                return Ok(existing.clone());
            }
            reg.set_resolution(hold_id, decision)
                .expect("hold exists")
                .clone()
        };
        let engine = self.shared.registry.read().get(share_id).cloned();
        match rec.origin {
            HoldOrigin::ServerRescan => match decision {
                HoldDecision::Confirm => {
                    if let Some(engine) = &engine {
                        engine.set_tombstone_origin(&rec.paths, TombstoneOrigin::Other);
                    }
                    let msg = Message::Delete {
                        paths: rec.paths.clone(),
                        deleted_at_ms: now_ms(),
                        deleter: engine
                            .as_ref()
                            .map(|e| e.node_id().to_string())
                            .unwrap_or_default(),
                    };
                    self.broadcast_to_share(share_id, &msg);
                }
                HoldDecision::Discard => {
                    if let Some(engine) = &engine {
                        engine.forget_paths(&rec.paths);
                    }
                }
            },
            HoldOrigin::ClientRescan => {
                self.send_resolved_to_share(share_id, &rec, decision);
            }
            HoldOrigin::InboundLedger => match decision {
                HoldDecision::Confirm => {
                    if let Some(engine) = &engine {
                        engine.merge_ledger(rec.ledger_entries.clone());
                        let mut covered: Vec<PathBuf> = Vec::new();
                        for (paths, stamp, deleter) in &rec.held_deletes {
                            let _ = engine.apply_deletes(paths, *stamp, deleter);
                            self.broadcast_to_share(
                                share_id,
                                &Message::Delete {
                                    paths: paths.clone(),
                                    deleted_at_ms: *stamp,
                                    deleter: deleter.clone(),
                                },
                            );
                            covered.extend(paths.iter().cloned());
                        }
                        let remaining: Vec<PathBuf> = rec
                            .paths
                            .iter()
                            .filter(|p| {
                                !covered
                                    .iter()
                                    .any(|q| *p == q || p.starts_with(q) || q.starts_with(p))
                            })
                            .cloned()
                            .collect();
                        if !remaining.is_empty() {
                            let stamp = rec
                                .ledger_entries
                                .iter()
                                .map(|e| e.deleted_at_ms)
                                .max()
                                .unwrap_or_else(now_ms);
                            let deleter = rec
                                .ledger_entries
                                .first()
                                .map(|e| e.deleter_node.clone())
                                .unwrap_or_else(|| engine.node_id().to_string());
                            let _ = engine.apply_deletes(&remaining, stamp, &deleter);
                            self.broadcast_to_share(
                                share_id,
                                &Message::Delete {
                                    paths: remaining,
                                    deleted_at_ms: stamp,
                                    deleter,
                                },
                            );
                        }
                    }
                    if let Some(r) = self.shared.holds.lock().get_mut(hold_id) {
                        r.ledger_entries.clear();
                        r.held_deletes.clear();
                    }
                    self.send_resolved_to_share(share_id, &rec, decision);
                }
                HoldDecision::Discard => {
                    if let Some(r) = self.shared.holds.lock().get_mut(hold_id) {
                        r.ledger_entries.clear();
                        r.held_deletes.clear();
                    }
                    self.send_resolved_to_share(share_id, &rec, decision);
                }
            },
        }
        Ok(self
            .shared
            .holds
            .lock()
            .get(hold_id)
            .cloned()
            .unwrap_or(rec))
    }

    fn broadcast_to_share(&self, share_id: &str, msg: &Message) {
        let Some(engine) = self.shared.registry.read().get(share_id).cloned() else {
            self.send_message_to_peers(share_id, msg);
            return;
        };
        broadcast_to_others(&engine, &self.shared.peers, share_id, "", msg);
    }

    fn send_resolved_to_share(
        &self,
        share_id: &str,
        rec: &HoldRecord,
        decision: HoldDecision,
    ) {
        for msg in resolved_messages(rec, decision) {
            self.send_message_to_peers(share_id, &msg);
        }
    }

    fn send_message_to_peers(&self, share_id: &str, msg: &Message) {
        let frame = match crate::protocol::serialise_message(msg) {
            Ok(f) => Arc::new(f),
            Err(e) => {
                error!("filesync: serialise resolved message: {e}");
                return;
            }
        };
        let peers = self.shared.peers.read();
        let Some(bucket) = peers.get(share_id) else {
            return;
        };
        for peer in bucket.values() {
            let _ = peer.broadcast_tx.try_send(Some(Arc::clone(&frame)));
        }
    }

    pub fn shutdown(&self) {
        self.stopped.store(true, Ordering::SeqCst);

        for (_, rt) in self.runtimes.lock().drain() {
            rt.stop.store(true, Ordering::SeqCst);
        }

        {
            let peers = self.shared.peers.read();
            for bucket in peers.values() {
                for peer in bucket.values() {
                    peer.conn.shutdown();
                    let _ = peer.broadcast_tx.try_send(None);
                }
            }
        }

        {
            let conns = self.active_conns.read();
            for conn in conns.iter() {
                conn.shutdown();
            }
        }
    }

    /// Register a new share engine (e.g. on `share.created`) and start its
    /// watcher/broadcaster runtime.
    pub fn register_share(&self, share_id: impl Into<String>, engine: Arc<SyncEngine>) {
        let share_id = share_id.into();
        self.shared
            .registry
            .write()
            .insert(share_id.clone(), engine);
        self.start_share_runtime(&share_id);
    }

    /// Remove a share engine (e.g. on `share.deleted`), stop its runtime and
    /// revoke/disconnect connected peers.
    pub fn unregister_share(&self, share_id: &str) {
        self.shared.registry.write().remove(share_id);
        self.stop_share_runtime(share_id);
        let removed = self.shared.peers.write().remove(share_id);
        if let Some(bucket) = removed {
            for (_, peer) in bucket {
                let _ = peer.conn.send(&Message::AccessRevoked {
                    reason: "share deleted".into(),
                });
                let _ = peer.broadcast_tx.try_send(None);
                peer.conn.shutdown();
            }
        }
    }

    /// Recompute connected peers' access views on `grant_added`/`grant_revoked`
    /// and push `AccessChanged` (or `AccessRevoked` + disconnect when no read
    /// access remains).
    pub fn recompute_access(&self, share_id: &str) {
        let mut revoked: Vec<Arc<Connection>> = Vec::new();
        {
            let peers_guard = self.shared.peers.read();
            let Some(bucket) = peers_guard.get(share_id) else {
                return;
            };
            for peer in bucket.values() {
                let old_regions = peer.access.read().regions().to_vec();
                let new_regions = peer.access.write().refresh();
                if !peer.access.read().has_any_read() {
                    let _ = peer.conn.send(&Message::AccessRevoked {
                        reason: "access revoked".into(),
                    });
                    revoked.push(Arc::clone(&peer.conn));
                } else if new_regions != old_regions {
                    let _ = peer.conn.send(&Message::AccessChanged {
                        regions: new_regions,
                    });
                }
            }
        }
        for conn in revoked {
            conn.shutdown();
        }
    }

    fn start_share_runtime(&self, share_id: &str) {
        let engine = match self.shared.registry.read().get(share_id).cloned() {
            Some(e) => e,
            None => return,
        };
        {
            let mut rts = self.runtimes.lock();
            if rts.contains_key(share_id) {
                return;
            }
            let (fs_tx, fs_rx) = bounded::<FsEvent>(4096);
            let stop = Arc::new(AtomicBool::new(false));
            let watcher = match watcher::start_watcher_with_stop(
                engine.root().to_path_buf(),
                fs_tx.clone(),
                Arc::clone(&stop),
            ) {
                Ok(h) => Some(h),
                Err(e) => {
                    warn!(
                        "filesync server: watcher failed for share {share_id} (offline?): {e}"
                    );
                    None
                }
            };

            let eng = engine.clone();
            let peers = Arc::clone(&self.shared.peers);
            let sid = share_id.to_string();
            let bus = self.shared.bus.clone();
            let stop_b = Arc::clone(&stop);
            let sent_bundles = Arc::clone(&self.shared.sent_bundles);
            let shared_b = self.shared.clone();
            let broadcaster = thread::Builder::new()
                .name(format!("srv-broadcast-{sid}"))
                .spawn(move || {
                    local_change_broadcaster(
                        eng,
                        peers,
                        sid,
                        fs_rx,
                        bus,
                        stop_b,
                        sent_bundles,
                        shared_b,
                    )
                })
                .ok();

            rts.insert(
                share_id.to_string(),
                ShareRuntime {
                    stop,
                    watcher,
                    broadcaster,
                    _fs_tx: fs_tx,
                },
            );
        }
    }

    fn stop_share_runtime(&self, share_id: &str) {
        if let Some(rt) = self.runtimes.lock().remove(share_id) {
            rt.stop.store(true, Ordering::SeqCst);
            // Threads poll the stop flag (50ms watcher / 200ms broadcaster)
            // and exit on their own; drop detaches them without blocking the
            // bus/HTTP caller. Keep handles in locals so they are dropped
            // after the stop flag is visible.
            drop(rt.watcher);
            drop(rt.broadcaster);
        }
    }

    pub fn run(&self) -> io::Result<()> {
        let listener = TcpListener::bind(&self.bind_addr)?;
        listener.set_nonblocking(true)?;
        self.run_with_listener(listener)
    }

    pub fn run_with_listener(&self, listener: TcpListener) -> io::Result<()> {
        let ids: Vec<String> = self.shared.registry.read().keys().cloned().collect();
        for id in ids {
            self.start_share_runtime(&id);
        }

        info!(
            "filesync server listening on {} (TLS 1.3, protocol v{}, max_frame={} MiB, max_decompressed={} MiB)",
            self.bind_addr,
            PROTOCOL_VERSION,
            MAX_FRAME_BYTES / (1024 * 1024),
            MAX_DECOMPRESSED_BYTES / (1024 * 1024),
        );
        debug!("filesync server: accept loop started");

        loop {
            if self.stopped.load(Ordering::SeqCst) {
                break;
            }
            match listener.accept() {
                Ok((stream, addr)) => {
                    info!("filesync: new connection from {addr}");
                    debug!(
                        "filesync: accepted TCP connection from {addr}, spawning handler thread"
                    );
                    let shared = self.shared.clone();
                    let active_conns = Arc::clone(&self.active_conns);
                    let tls = Arc::clone(&self.tls_config);
                    let bind_timeout = self.bind_timeout;
                    thread::Builder::new()
                        .name(format!("srv-client-{addr}"))
                        .spawn(move || {
                            if let Err(e) = handle_client(
                                stream,
                                addr.to_string(),
                                shared,
                                active_conns,
                                tls,
                                bind_timeout,
                            ) {
                                error!("filesync: client {addr} session error: {e}");
                            }
                            info!("filesync: client {addr} disconnected");
                        })?;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(20));
                }
                Err(e) => {
                    if !self.stopped.load(Ordering::SeqCst) {
                        error!("filesync: accept error: {e}");
                    }
                    break;
                }
            }
        }
        Ok(())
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
                conn.heartbeat_maintenance()?;
            }
            Err(e) => return Err(e),
        }
    }
}

/// Like [`recv_with_heartbeat`] but bounded by `deadline`.
fn recv_until(conn: &Connection, deadline: Instant) -> io::Result<Message> {
    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "timed out waiting for ShareBind",
            ));
        }
        let wait = deadline
            .saturating_duration_since(now)
            .min(Duration::from_secs(HEARTBEAT_POLL_SECS))
            .max(Duration::from_millis(1));
        match conn.recv_timeout(wait) {
            Ok(msg) => return Ok(msg),
            Err(e)
                if e.kind() == io::ErrorKind::TimedOut
                    || e.kind() == io::ErrorKind::WouldBlock =>
            {
                conn.heartbeat_maintenance()?;
            }
            Err(e) => return Err(e),
        }
    }
}

fn auth_for_bound_user(user: &str, user_store: &UserStore) -> AuthContext {
    let mut groups = user_store.groups_for_user(user);
    if user == "admin" && !groups.iter().any(|g| g == "admin") {
        groups.push("admin".into());
        if !groups.iter().any(|g| g == "user") {
            groups.push("user".into());
        }
    }
    AuthContext {
        username: user.to_string(),
        display_name: user.to_string(),
        groups,
        method: AuthMethod::DevMode,
    }
}

fn visible_shares(shared: &Shared, bound_user: Option<&str>) -> Vec<ShareListItem> {
    let Some(user) = bound_user else {
        return Vec::new();
    };
    let auth = auth_for_bound_user(user, &shared.user_store);
    let mut out = Vec::new();
    for share in shared.shares.shares() {
        let view = AccessView::new(Arc::clone(&shared.shares), auth.clone(), share.id.clone());
        if !view.has_any_read() {
            continue;
        }
        let role = view
            .regions
            .iter()
            .map(|(_, r)| *r)
            .max()
            .unwrap_or(Role::None);
        if !role.can_read() {
            continue;
        }
        out.push(ShareListItem {
            id: share.id,
            name: share.name,
            role,
        });
    }
    out
}

fn resolve_bind(
    shared: &Shared,
    fingerprint: &str,
    share_name: &str,
    share_id: Option<&str>,
) -> Result<BoundState, (RejectCode, String)> {
    let bound_user = shared
        .known_clients
        .lock()
        .get(fingerprint)
        .and_then(|c| c.bound_user.clone());
    let Some(bound_user) = bound_user else {
        return Err((
            RejectCode::Forbidden,
            "client is not bound to a user".into(),
        ));
    };
    let share = match share_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(id) => shared.shares.get_share(id),
        None => shared.shares.share_by_name(share_name),
    };
    let Some(share) = share else {
        return Err((
            RejectCode::Unknown,
            format!(
                "unknown share (name={:?}, id={:?})",
                share_name,
                share_id.unwrap_or("")
            ),
        ));
    };
    let auth = auth_for_bound_user(&bound_user, &shared.user_store);
    let view = AccessView::new(Arc::clone(&shared.shares), auth, share.id.clone());
    if !view.has_any_read() {
        return Err((
            RejectCode::Forbidden,
            format!("user '{bound_user}' has no access to share '{}'", share.name),
        ));
    }
    let engine = match shared.registry.read().get(&share.id).cloned() {
        Some(e) => e,
        None => {
            return Err((
                RejectCode::Offline,
                format!("share '{}' is offline (no engine)", share.name),
            ))
        }
    };
    if let Err(e) = engine.check_marker() {
        return Err((
            RejectCode::Offline,
            format!("share '{}' is offline: {e}", share.name),
        ));
    }
    Ok(BoundState {
        share_id: share.id,
        engine,
        access: Arc::new(RwLock::new(view)),
    })
}

fn reject_already_bound(conn: &Connection, what: &str) -> io::Error {
    let reason = format!("connection already bound to a share ({what} not allowed)");
    let _ = conn.send(&Message::Rejected {
        code: RejectCode::Other,
        reason: reason.clone(),
    });
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

#[allow(clippy::too_many_arguments)]
fn handle_client(
    stream: TcpStream,
    addr: String,
    shared: Shared,
    active_conns: Arc<RwLock<Vec<Arc<Connection>>>>,
    tls_config: Arc<rustls::ServerConfig>,
    bind_timeout: Duration,
) -> io::Result<()> {
    let conn = Arc::new(Connection::new_server(stream, tls_config)?);
    let notified = AtomicBool::new(false);
    let result = handle_client_session(
        Arc::clone(&conn),
        addr,
        shared,
        active_conns,
        bind_timeout,
        &notified,
    );
    if let Err(ref e) = result {
        let kind = e.kind();
        if !notified.load(Ordering::SeqCst)
            && !matches!(
                kind,
                io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::NotConnected
            )
        {
            // Best-effort protocol error so the peer does not just see a bare
            // TLS EOF when the server aborts a live session.
            let _ = conn.send(&Message::Rejected {
                code: RejectCode::Other,
                reason: format!("server error: {e}"),
            });
        }
    }
    conn.shutdown();
    result
}

#[allow(clippy::too_many_arguments)]
fn handle_client_session(
    conn: Arc<Connection>,
    addr: String,
    shared: Shared,
    active_conns: Arc<RwLock<Vec<Arc<Connection>>>>,
    bind_timeout: Duration,
    notified: &AtomicBool,
) -> io::Result<()> {
    debug!("filesync: TLS handshake complete with new client");

    let client_fp = match &conn.peer_cert {
        Some(der) => cert_fingerprint(der),
        None => {
            warn!("filesync: client at {addr} did not present a certificate — rejecting");
            notified.store(true, Ordering::SeqCst);
            let _ = conn.send(&Message::Rejected {
                code: RejectCode::Forbidden,
                reason: "no client certificate presented".into(),
            });
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "no client certificate",
            ));
        }
    };
    debug!("filesync: client cert fingerprint: {}…", &client_fp[..16]);

    active_conns.write().push(conn.clone());
    let _conn_guard = ConnGuard {
        conn: conn.clone(),
        active_conns,
    };

    // ---- Hello + version check ----
    let node_id = match recv_with_heartbeat(&conn)? {
        Message::Hello {
            node_id,
            protocol_version,
            ..
        } => {
            if protocol_version != PROTOCOL_VERSION {
                let reason = format!(
                    "protocol version mismatch — server={PROTOCOL_VERSION}, client={protocol_version}"
                );
                notified.store(true, Ordering::SeqCst);
                let _ = conn.send(&Message::Rejected {
                    code: RejectCode::VersionMismatch,
                    reason: reason.clone(),
                });
                return Err(io::Error::new(io::ErrorKind::InvalidData, reason));
            }
            debug!("filesync: received Hello from {node_id} proto={protocol_version}");

            let (status, is_new, label, requested_user) = {
                let mut kc = shared.known_clients.lock();
                let is_new = kc.upsert_pending(&node_id, &client_fp, &addr);
                let status = kc.status(&client_fp).unwrap_or(ClientStatus::Pending);
                let (label, requested_user) = kc
                    .get(&client_fp)
                    .map(|c| (c.label.clone(), c.requested_user.clone()))
                    .unwrap_or_default();
                (status, is_new, label, requested_user)
            };
            let who = crate::known_hosts::client_ref(&node_id, &label);

            match (status, is_new) {
                (ClientStatus::Allowed, _) => {
                    info!(
                        "filesync: client {who} authorized (fp: {}…)",
                        &client_fp[..16]
                    );
                }
                (ClientStatus::Pending, is_new) => {
                    if is_new {
                        info!(
                            "filesync: unknown client {who} (fp: {}…) — pending admin approval",
                            &client_fp[..16]
                        );
                        if let Some(ref bus) = shared.bus {
                            bus.publish(
                                "filesync",
                                "security.known_client.pending",
                                serde_json::json!({
                                    "fingerprint":    &client_fp,
                                    "node_id":        &node_id,
                                    "label":          &label,
                                    "addr":           &addr,
                                    "requested_user": &requested_user,
                                    "actor":          serde_json::Value::Null,
                                }),
                            );
                        }
                    } else {
                        debug!(
                            "filesync: client {who} still pending (fp: {}…)",
                            &client_fp[..16]
                        );
                    }
                    notified.store(true, Ordering::SeqCst);
                    let _ = conn.send(&Message::ApprovalPending {
                        fingerprint: client_fp,
                    });
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "filesync: client pending approval",
                    ));
                }
                (ClientStatus::Rejected, _) => {
                    warn!(
                        "filesync: rejected client {who} (fp: {}…)",
                        &client_fp[..16]
                    );
                    notified.store(true, Ordering::SeqCst);
                    let _ = conn.send(&Message::Rejected {
                        code: RejectCode::Forbidden,
                        reason: "client rejected by administrator".into(),
                    });
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "filesync: client rejected",
                    ));
                }
            }

            node_id
        }
        _ => {
            notified.store(true, Ordering::SeqCst);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "filesync: expected Hello as first message",
            ));
        }
    };

    conn.send(&Message::Hello {
        node_id: shared.node_id.clone(),
        protocol_version: PROTOCOL_VERSION,
        credential: None,
    })?;
    debug!("filesync: sent Hello response to {node_id}");

    // ---- Pre-bind phase: Hello/ShareListRequest/ShareBind only, 15 s ----
    let bind_deadline = Instant::now() + bind_timeout;
    let bound = loop {
        let msg = match recv_until(&conn, bind_deadline) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                let reason = "timed out waiting for ShareBind";
                notified.store(true, Ordering::SeqCst);
                let _ = conn.send(&Message::Rejected {
                    code: RejectCode::Other,
                    reason: reason.into(),
                });
                return Err(io::Error::new(io::ErrorKind::TimedOut, reason));
            }
            Err(e) => return Err(e),
        };
        match msg {
            Message::ShareListRequest => {
                let bound_user = shared
                    .known_clients
                    .lock()
                    .get(&client_fp)
                    .and_then(|c| c.bound_user.clone());
                let shares = visible_shares(&shared, bound_user.as_deref());
                conn.send(&Message::ShareList { shares })?;
            }
            Message::ShareBind {
                share_name,
                share_id,
            } => match resolve_bind(&shared, &client_fp, &share_name, share_id.as_deref()) {
                Ok(bound) => {
                    let regions = bound.access.read().regions().to_vec();
                    conn.send(&Message::ShareBound {
                        share_id: bound.share_id.clone(),
                        regions,
                    })?;
                    debug!(
                        "filesync: {node_id} bound to share {}",
                        bound.share_id
                    );
                    break bound;
                }
                Err((code, reason)) => {
                    warn!(
                        "filesync: ShareBind rejected for {node_id}: {code} — {reason}"
                    );
                    notified.store(true, Ordering::SeqCst);
                    let _ = conn.send(&Message::Rejected {
                        code,
                        reason: reason.clone(),
                    });
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, reason));
                }
            },
            other => {
                let reason = format!(
                    "expected ShareBind or ShareListRequest before binding, got {other:?}"
                );
                notified.store(true, Ordering::SeqCst);
                let _ = conn.send(&Message::Rejected {
                    code: RejectCode::Other,
                    reason: reason.clone(),
                });
                return Err(io::Error::new(io::ErrorKind::InvalidData, reason));
            }
        }
    };

    let BoundState {
        share_id,
        engine,
        access,
    } = bound;
    let conn_id = format!("conn-{:x}", crate::timestamp_id());
    let client_id = conn_id.clone();
    debug!(
        "filesync: conn {conn_id} bound to share {share_id} (node_id={node_id})"
    );

    // ---- Deletion-ledger exchange (server speaks first, client replies) ----
    let outbound_entries =
        filter_ledger_outbound(&access.read(), engine.ledger_entries_unheld());
    conn.send(&Message::LedgerExchange {
        entries: outbound_entries,
    })?;
    debug!("filesync: sent LedgerExchange to {client_id}");
    let peer_ledger_entries = loop {
        match recv_with_heartbeat(&conn)? {
            Message::LedgerExchange { entries } => break entries,
            Message::TripwireReport {
                hold_id,
                count,
                sample,
            } => {
                handle_tripwire_report(
                    &shared,
                    &share_id,
                    &client_fp,
                    &conn,
                    hold_id,
                    count,
                    sample,
                )?;
            }
            Message::ShareBind { .. } => {
                notified.store(true, Ordering::SeqCst);
                return Err(reject_already_bound(&conn, "ShareBind"));
            }
            Message::ShareListRequest => {
                notified.store(true, Ordering::SeqCst);
                return Err(reject_already_bound(&conn, "ShareListRequest"));
            }
            _ => {
                notified.store(true, Ordering::SeqCst);
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "filesync: expected LedgerExchange",
                ));
            }
        }
    };
    let dropped_paths: Vec<PathBuf> = {
        let view = access.read();
        peer_ledger_entries
            .iter()
            .filter(|e| !view.can_write_path(&e.path))
            .map(|e| e.path.clone())
            .collect()
    };
    let (kept_entries, dropped_count) =
        filter_ledger_inbound(&access.read(), peer_ledger_entries);
    if dropped_count > 0 {
        warn!(
            "filesync: dropped {dropped_count} non-editor ledger entr(ies) from {client_id} on share {share_id}"
        );
        let _ = conn.send(&Message::PermissionDenied {
            reason: "ledger entries require editor role".into(),
            paths: dropped_paths,
        });
    }

    // Inbound per-connection ledger tripwire: deletes only (`alive=false`),
    // excluding entries already known to the server (echoes of its own
    // tombstones), threshold max(100, 20% server manifest at exchange start).
    let manifest_entries = {
        let cached = engine.get_manifest();
        if cached.files.is_empty() {
            let m = engine.scan()?;
            if let Some(report) = engine.take_scan_report() {
                if let Some(rec) = check_scan_report_shared(&shared, &share_id, &report) {
                    warn!(
                        "filesync: server-rescan tripwire held {} delete(s) (hold {})",
                        rec.count, rec.hold_id
                    );
                }
            }
            m.files.len() as u64
        } else {
            cached.files.len() as u64
        }
    };
    let known = engine.ledger_snapshot();
    let new_delete_entries: Vec<TombstoneDto> = kept_entries
        .iter()
        .filter(|e| {
            !e.alive
                && !known
                    .get(&e.path)
                    .map(|t| t.deleted_at_ms >= e.deleted_at_ms)
                    .unwrap_or(false)
        })
        .cloned()
        .collect();
    let delete_paths_all: Vec<PathBuf> = {
        let mut v: Vec<PathBuf> = new_delete_entries
            .iter()
            .map(|e| e.path.clone())
            .collect();
        v.sort();
        v.dedup();
        v
    };
    let candidate_id = if delete_paths_all.is_empty() {
        None
    } else {
        Some(hold_id(&share_id, HoldOrigin::InboundLedger, &delete_paths_all))
    };
    let resolved = candidate_id.as_ref().and_then(|hid| {
        let reg = shared.holds.lock();
        reg.get(hid)
            .filter(|r| r.origin == HoldOrigin::InboundLedger && r.resolution.is_some())
            .cloned()
    });
    if let Some(rec) = resolved {
        let dec = rec.resolution.unwrap();
        match dec {
            HoldDecision::Confirm => {
                let merged = engine.merge_ledger(kept_entries.clone());
                debug!("filesync: merged {merged} tombstone(s) from {client_id} (confirmed hold)");
                send_resolved_direct(&conn, &rec, HoldDecision::Confirm)?;
            }
            HoldDecision::Discard => {
                let alive_only: Vec<TombstoneDto> =
                    kept_entries.iter().filter(|e| e.alive).cloned().collect();
                engine.merge_ledger(alive_only);
                send_resolved_direct(&conn, &rec, HoldDecision::Discard)?;
            }
        }
    } else if !new_delete_entries.is_empty()
        && trips(
            HoldOrigin::InboundLedger,
            manifest_entries,
            new_delete_entries.len() as u64,
        )
    {
        let hid = candidate_id.clone().unwrap_or_default();
        let active = shared
            .holds
            .lock()
            .get(&hid)
            .filter(|r| r.origin == HoldOrigin::InboundLedger && r.resolution.is_none())
            .cloned();
        if let Some(rec) = active {
            let alive_only: Vec<TombstoneDto> =
                kept_entries.iter().filter(|e| e.alive).cloned().collect();
            engine.merge_ledger(alive_only);
            conn.send(&Message::TripwireHold {
                hold_id: rec.hold_id.clone(),
                count: rec.count,
            })?;
            debug!(
                "filesync: re-detected inbound ledger hold {} on share {share_id} for {client_id} (count={})",
                rec.hold_id, rec.count
            );
        } else {
            let alive_only: Vec<TombstoneDto> =
                kept_entries.iter().filter(|e| e.alive).cloned().collect();
            engine.merge_ledger(alive_only);
            let (node_id_known, bound_user) = {
                let kc = shared.known_clients.lock();
                let c = kc.get(&client_fp);
                (
                    c.map(|c| c.node_id.clone()).filter(|s| !s.is_empty()),
                    c.and_then(|c| c.bound_user.clone()),
                )
            };
            let count = new_delete_entries.len() as u64;
            let sample = sample_of(&delete_paths_all);
            let (hold_id_v, count_v) = {
                let mut reg = shared.holds.lock();
                let rec = reg.register_with_id(
                    &hid,
                    &share_id,
                    HoldOrigin::InboundLedger,
                    delete_paths_all.clone(),
                    count,
                    sample,
                    Some(client_fp.clone()),
                    node_id_known,
                    bound_user,
                );
                let id = rec.hold_id.clone();
                let count = rec.count;
                if let Some(r) = reg.get_mut(&id) {
                    r.ledger_entries = new_delete_entries.clone();
                }
                (id, count)
            };
            conn.send(&Message::TripwireHold {
                hold_id: hold_id_v.clone(),
                count: count_v,
            })?;
            warn!(
                "filesync: inbound ledger tripwire held {count_v} delete(s) from {client_id} on share {share_id} (hold {hold_id_v})"
            );
        }
    } else {
        let merged = engine.merge_ledger(kept_entries);
        debug!("filesync: merged {merged} tombstone(s) from {client_id}");
    }
    // NOTE: LedgerAck intentionally not sent — no side reads it.

    // ---- Action-journal drain before manifests are compared ----
    let remote_raw = recv_action_drain(
        &client_id,
        &client_fp,
        &engine,
        &conn,
        &shared,
        &share_id,
        &access,
        &shared.bus,
        notified,
    )?;
    let remote = filter_manifest_outbound(&access.read(), &remote_raw);
    let r_files = remote.files.values().filter(|m| !m.is_dir).count();
    let r_dirs = remote.files.values().filter(|m| m.is_dir).count();
    debug!(
        "filesync: {client_id} manifest — {} file(s) {} dir(s)",
        r_files, r_dirs
    );

    let cached = engine.get_manifest();
    let local = if cached.files.is_empty() {
        debug!("filesync: no cached manifest yet, running full scan for {client_id}");
        let m = engine.scan()?;
        if let Some(report) = engine.take_scan_report() {
            let _ = check_scan_report_shared(&shared, &share_id, &report);
        }
        m
    } else {
        debug!(
            "filesync: reusing cached manifest for {client_id} ({} entries)",
            cached.files.len()
        );
        cached
    };
    let l_files = local.files.values().filter(|m| !m.is_dir).count();
    let l_dirs = local.files.values().filter(|m| m.is_dir).count();
    let l_bytes: u64 = local.files.values().map(|m| m.size).sum();
    debug!(
        "filesync: server manifest — {} file(s) {} dir(s) {} B",
        l_files, l_dirs, l_bytes
    );
    let local_visible = filter_manifest_outbound(&access.read(), &local);
    conn.send(&Message::ManifestExchange(local_visible))?;
    debug!("filesync: sent ManifestExchange to {client_id}");

    let editable_from_client: Vec<PathBuf> = {
        let view = access.read();
        manifest::compute_send_list(&remote, &local, false)
            .into_iter()
            .filter(|p| view.can_write_path(p))
            .collect()
    };
    let bytes_from_client: u64 = editable_from_client
        .iter()
        .filter_map(|p| remote.files.get(p))
        .filter(|m| !m.is_dir)
        .map(|m| m.size)
        .sum();
    if bytes_from_client > 0 {
        let avail = common::available_disk_space(engine.root()).unwrap_or(0);
        if avail < bytes_from_client {
            error!(
                "filesync: not enough disk space on server for {client_id} — \
                 {avail} B available, {bytes_from_client} B required; aborting sync"
            );
            notified.store(true, Ordering::SeqCst);
            let _ = conn.send(&Message::InsufficientDiskSpace {
                available_bytes: avail,
                required_bytes: bytes_from_client,
            });
            return Err(io::Error::new(
                io::ErrorKind::StorageFull,
                format!(
                    "filesync: server out of disk space: \
                     {avail} B available, {bytes_from_client} B required"
                ),
            ));
        }
        debug!(
            "filesync: disk-space check OK for {client_id} — \
             {avail} B available, {bytes_from_client} B required"
        );
    }

    let raw_to_client: Vec<PathBuf> = {
        let view = access.read();
        manifest::compute_send_list(&local, &remote, true)
            .into_iter()
            .filter(|p| {
                local
                    .files
                    .get(p)
                    .map(|m| view.is_visible(p, m.is_dir))
                    .unwrap_or(false)
            })
            .collect()
    };
    let snap = engine.ledger_snapshot();
    let (to_client, recreated) =
        manifest::filter_resurrected(raw_to_client.clone(), &local, Some(&snap));
    // Tombstone wins over our stale copy: converge by deleting locally while
    // preserving the original tombstone stamp (never re-stamp here). Only an
    // editor peer can trigger this local convergence.
    {
        let view = access.read();
        let send_set: HashSet<&PathBuf> = to_client.iter().collect();
        for path in raw_to_client.iter().filter(|p| !send_set.contains(p)) {
            if !view.can_write_path(path) {
                continue;
            }
            if let Some(tomb) = snap.get(path) {
                debug!("filesync: tombstone wins for {path:?} — deleting local stale copy");
                engine.apply_deletes(&[path.clone()], tomb.deleted_at_ms, &tomb.deleter_node)?;
            }
        }
    }
    // Refresh: veto step changed disk + manifest.
    let local = engine.get_manifest();
    // Tell the peer about deletes it missed while offline, translated per peer.
    {
        let view = access.read();
        for (path, deleted_at_ms, deleter) in compute_deletes_to_push(&local, &remote, &snap) {
            debug!("filesync: pushing missed delete {path:?} to {client_id}");
            let msg = Message::Delete {
                paths: vec![path],
                deleted_at_ms,
                deleter,
            };
            for out in filter_message_for_peer(&engine, &view, &msg) {
                conn.send(&out)?;
            }
        }
    }
    let files_sent_to_client = to_client
        .iter()
        .filter(|p| local.files.get(*p).map(|m| !m.is_dir).unwrap_or(false))
        .count();
    let bytes_sent_to_client: u64 = to_client
        .iter()
        .filter_map(|p| local.files.get(p))
        .map(|m| m.size)
        .sum();
    debug!(
        "filesync: initial sync plan for {client_id} — {} path(s): {} file(s) {} B",
        to_client.len(),
        files_sent_to_client,
        bytes_sent_to_client
    );

    if !to_client.is_empty() {
        info!(
            "filesync: sending {} file(s) to {client_id}",
            to_client.len()
        );
        engine.send_paths(&to_client, &conn)?;
        debug!("filesync: send_paths to {client_id} complete");
    }
    // Legitimate recreates were just uploaded — lift their stale tombstones.
    engine.clear_tombstones(&recreated);
    conn.send(&Message::SyncComplete)?;
    debug!("filesync: sent SyncComplete to {client_id}, waiting for client's initial sync");

    let mut files_received = 0usize;
    let mut bytes_received: u64 = 0;

    let sync_start = Instant::now();
    loop {
        match recv_with_heartbeat(&conn)? {
            msg @ (Message::Bundle(_)
            | Message::LargeFileStart { .. }
            | Message::LargeFileChunk { .. }
            | Message::LargeFileEnd { .. }
            | Message::Delete { .. }
            | Message::Rename { .. }) => {
                let view = access.read().clone();
                let applied =
                    apply_client_action(&engine, &conn, &shared, &share_id, &view, &client_id, msg);
                if applied.ok {
                    files_received += applied.files;
                    bytes_received += applied.bytes;
                }
            }
            Message::ShareBind { .. } => {
                notified.store(true, Ordering::SeqCst);
                return Err(reject_already_bound(&conn, "ShareBind"));
            }
            Message::ShareListRequest => {
                notified.store(true, Ordering::SeqCst);
                return Err(reject_already_bound(&conn, "ShareListRequest"));
            }
            Message::SyncComplete => {
                debug!(
                    "filesync: received SyncComplete from {client_id} — initial sync complete in {}ms",
                    sync_start.elapsed().as_millis()
                );
                break;
            }
            Message::InsufficientDiskSpace {
                available_bytes,
                required_bytes,
            } => {
                error!(
                    "filesync: client {client_id} reports insufficient disk space during upload — \
                     {available_bytes} B available, {required_bytes} B required; aborting sync"
                );
                notified.store(true, Ordering::SeqCst);
                return Err(io::Error::new(
                    io::ErrorKind::StorageFull,
                    format!(
                        "filesync: client {client_id} out of disk space: \
                         {available_bytes} B available, {required_bytes} B required"
                    ),
                ));
            }
            msg @ Message::RequestChunks { .. } => {
                if let Message::RequestChunks {
                    path,
                    chunk_indices,
                } = msg
                {
                    handle_request_chunks(
                        &engine,
                        &access.read(),
                        &conn,
                        &path,
                        &chunk_indices,
                        &client_id,
                    );
                }
            }
            other => {
                warn!(
                    "filesync: unexpected message during initial sync from {client_id}: {other:?}"
                );
            }
        }
    }

    let peer_count = {
        let peers = shared.peers.read();
        peers.get(&share_id).map(|b| b.len()).unwrap_or(0) + 1
    };
    if let Some(ref bus) = shared.bus {
        bus.publish(
            "filesync",
            "filesync.sync_stats",
            serde_json::json!({
                "node":                    engine.node_id(),
                "peer":                    client_id,
                "node_id":                 node_id,
                "role":                    "server",
                "share_id":                share_id,
                "files_sent":              files_sent_to_client,
                "bytes_sent":              bytes_sent_to_client,
                "files_received":          files_received,
                "bytes_received":          bytes_received,
                "total_entries_in_manifest": local.files.len(),
            }),
        );

        bus.publish(
            "filesync",
            "filesync.client_joined",
            serde_json::json!({
                "client_id":       client_id,
                "share_id":        share_id,
                "connected_peers": peer_count,
                "files_exchanged": files_sent_to_client + files_received,
                "bytes_exchanged": bytes_sent_to_client + bytes_received,
            }),
        );
    }
    debug!("filesync: bus events published for {client_id} (peer_count={peer_count})");

    let (bcast_tx, bcast_rx) = bounded::<Option<Frame>>(CLIENT_BROADCAST_DEPTH);
    // Replay any resolved holds for this share to the freshly live connection
    // (covers resolutions that landed while the peer was still handshaking).
    {
        let reg = shared.holds.lock();
        let mut resolved: Vec<(&HoldRecord, HoldDecision)> = reg
            .list_all(&share_id)
            .into_iter()
            .filter_map(|h| h.resolution.map(|d| (h, d)))
            .collect();
        resolved.sort_by(|a, b| a.0.hold_id.cmp(&b.0.hold_id));
        for (rec, dec) in resolved {
            for msg in resolved_messages(rec, dec) {
                if let Ok(frame) = crate::protocol::serialise_message(&msg) {
                    let _ = bcast_tx.try_send(Some(Arc::new(frame)));
                }
            }
        }
    }
    let bcast_tx_peer = bcast_tx.clone();
    shared
        .peers
        .write()
        .entry(share_id.clone())
        .or_default()
        .insert(
            conn_id.clone(),
            Peer {
                broadcast_tx: bcast_tx_peer,
                conn: conn.clone(),
                fingerprint: client_fp.clone(),
                access: Arc::clone(&access),
            },
        );

    debug!("filesync: spawning broadcast-fwd and recv threads for {client_id}");
    let conn_fwd = conn.clone();
    let fwd_handle = thread::Builder::new()
        .name(format!("srv-bcast-fwd-{client_id}"))
        .spawn(move || loop {
            match bcast_rx.recv_timeout(Duration::from_secs(HEARTBEAT_POLL_SECS)) {
                Ok(Some(frame)) => {
                    if conn_fwd.send_frame_with_heartbeat(frame).is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(RecvTimeoutError::Timeout) => {
                    if conn_fwd.heartbeat_maintenance().is_err() {
                        break;
                    }
                }
                Err(RecvTimeoutError::Disconnected) => break,
            }
        })?;

    let (done_tx, done_rx) = bounded::<()>(1);
    let eng_r = engine.clone();
    let conn_r = conn.clone();
    let shared_r = shared.clone();
    let share_id_r = share_id.clone();
    let access_r = Arc::clone(&access);
    let cid = client_id.clone();
    let fp_r = client_fp.clone();
    let recv_handle = thread::Builder::new()
        .name(format!("srv-recv-{client_id}"))
        .spawn(move || {
            client_recv_loop(
                cid, fp_r, eng_r, conn_r, shared_r, share_id_r, access_r,
            );
            let _ = done_tx.send(());
        })?;

    let _ = done_rx.recv();
    debug!("filesync: {client_id} recv thread done, removing from peer map");

    {
        let mut peers = shared.peers.write();
        if let Some(bucket) = peers.get_mut(&share_id) {
            bucket.remove(&conn_id);
            if bucket.is_empty() {
                peers.remove(&share_id);
            }
        }
    }
    debug!(
        "filesync: {client_id} removed from peer map ({} peer(s) remaining)",
        shared
            .peers
            .read()
            .get(&share_id)
            .map(|b| b.len())
            .unwrap_or(0)
    );

    conn.shutdown();
    recv_handle.join().ok();
    fwd_handle.join().ok();

    Ok(())
}

/// Receives the client's action-journal drain. It ends at the client's
/// ManifestExchange (sent after the drain). Each `ActionBatchEnd` is
/// acknowledged only up to the contiguous-applied prefix of its chunk: a
/// message whose apply failed stops the prefix; denials are acknowledged
/// (the batch drains; `PermissionDenied` reports the denied paths).
#[allow(clippy::too_many_arguments)]
fn recv_action_drain(
    client_id: &str,
    client_fp: &str,
    engine: &Arc<SyncEngine>,
    conn: &Arc<Connection>,
    shared: &Shared,
    share_id: &str,
    access: &Arc<RwLock<AccessView>>,
    _bus: &Option<Arc<MessageBus>>,
    notified: &AtomicBool,
) -> io::Result<Manifest> {
    let mut last_acked: u64 = 0;
    let mut chunk_failed = false;
    loop {
        match recv_with_heartbeat(conn)? {
            Message::ManifestExchange(m) => return Ok(m),
            Message::TripwireReport {
                hold_id,
                count,
                sample,
            } => {
                handle_tripwire_report(
                    shared,
                    share_id,
                    client_fp,
                    conn,
                    hold_id,
                    count,
                    sample,
                )?;
            }
            Message::ShareBind { .. } => {
                notified.store(true, Ordering::SeqCst);
                return Err(reject_already_bound(conn, "ShareBind"));
            }
            Message::ShareListRequest => {
                notified.store(true, Ordering::SeqCst);
                return Err(reject_already_bound(conn, "ShareListRequest"));
            }
            Message::ActionBatchEnd { upto_seq } => {
                engine.flush_ledger();
                let ack_upto = if chunk_failed {
                    last_acked
                } else {
                    upto_seq.max(last_acked)
                };
                conn.send(&Message::ActionBatchAck {
                    upto_seq: ack_upto,
                })?;
                if chunk_failed {
                    debug!(
                        "filesync: partial ack ≤{ack_upto} to {client_id} (chunk ≤{upto_seq} had failures)"
                    );
                } else {
                    last_acked = ack_upto;
                    debug!("filesync: acked action batch ≤{ack_upto} from {client_id}");
                }
                chunk_failed = false;
            }
            Message::InsufficientDiskSpace {
                available_bytes,
                required_bytes,
            } => {
                error!(
                    "filesync: client {client_id} reports insufficient disk space — \
                     {available_bytes} B available, {required_bytes} B required; aborting sync"
                );
                notified.store(true, Ordering::SeqCst);
                return Err(io::Error::new(
                    io::ErrorKind::StorageFull,
                    format!(
                        "filesync: client {client_id} out of disk space: \
                         {available_bytes} B available, {required_bytes} B required"
                    ),
                ));
            }
            msg @ (Message::Bundle(_)
            | Message::LargeFileStart { .. }
            | Message::LargeFileChunk { .. }
            | Message::LargeFileEnd { .. }
            | Message::Delete { .. }
            | Message::Rename { .. }) => {
                let view = access.read().clone();
                let applied = apply_client_action(
                    engine, conn, shared, share_id, &view, client_id, msg,
                );
                if !applied.ok {
                    chunk_failed = true;
                }
            }
            Message::PermissionDenied { .. }
            | Message::AccessChanged { .. }
            | Message::AccessRevoked { .. } => {}
            other => {
                warn!("filesync: unexpected message during action drain from {client_id}: {other:?}");
            }
        }
    }
}

/// Applies one client-originated action (live or journal drain) and relays
/// it to the other peers, keeping the action stamp so they judge it the same.
///
/// Returns `ok = true` for applied/denied actions (denials send
/// `PermissionDenied` and allow the journal batch ack to advance), `false`
/// only for genuine apply failures / missing large-file chunks (the ack must
/// not advance past them).
#[allow(clippy::too_many_arguments)]
fn apply_client_action(
    engine: &Arc<SyncEngine>,
    conn: &Arc<Connection>,
    shared: &Shared,
    share_id: &str,
    view: &AccessView,
    client_id: &str,
    msg: Message,
) -> Applied {
    let bus = &shared.bus;
    let deny = |reason: &str, paths: Vec<PathBuf>| {
        let _ = conn.send(&Message::PermissionDenied {
            reason: reason.to_string(),
            paths,
        });
    };
    match msg {
        Message::Bundle(b) => {
            let (filtered, denied) = filter_bundle_inbound(view, engine, &b);
            if !denied.is_empty() {
                deny("bundle entries require editor role", denied);
            }
            if filtered.files.is_empty() {
                return Applied::ok();
            }
            let mut b = filtered;
            let n_files = b.files.iter().filter(|f| !f.metadata.is_dir).count();
            let b_bytes: u64 = b.files.iter().map(|f| f.metadata.size).sum();
            debug!(
                "filesync: recv Bundle from {client_id}: bundle_id={} files={} size={} B",
                b.bundle_id, n_files, b_bytes
            );
            common::clamp_bundle(&mut b, client_id, "filesync");
            match common::handle_recv_bundle(engine, &b, client_id, bus, "filesync") {
                Ok(_) => {
                    broadcast_to_others(
                        engine,
                        &shared.peers,
                        share_id,
                        client_id,
                        &Message::Bundle(b),
                    );
                    Applied {
                        ok: true,
                        files: n_files,
                        bytes: b_bytes,
                    }
                }
                Err(e) => {
                    error!("filesync: apply_bundle from {client_id}: {e}");
                    Applied::failed()
                }
            }
        }
        Message::LargeFileStart {
            metadata,
            total_chunks,
            action_ms,
        } => {
            debug!(
                "filesync: recv LargeFileStart from {client_id}: path={:?} size={} B chunks={}",
                metadata.rel_path, metadata.size, total_chunks
            );
            if !view.can_edit(&metadata.rel_path, metadata.is_dir) {
                deny(
                    "large-file upload requires editor role",
                    vec![metadata.rel_path.clone()],
                );
                engine.abort_large_file(&metadata.rel_path);
                return Applied::ok();
            }
            let action_ms =
                common::clamp_future_stamp_opt(action_ms, client_id, "large-file-start", "filesync");
            match common::handle_recv_large_file_start(
                engine,
                metadata.clone(),
                total_chunks,
                action_ms,
                client_id,
                "filesync",
            ) {
                Ok(()) => {
                    broadcast_to_others(
                        engine,
                        &shared.peers,
                        share_id,
                        client_id,
                        &Message::LargeFileStart {
                            metadata,
                            total_chunks,
                            action_ms,
                        },
                    );
                    Applied::ok()
                }
                Err(e) => {
                    error!("filesync: large_file_start from {client_id}: {e}");
                    engine.abort_large_file(&metadata.rel_path);
                    Applied::failed()
                }
            }
        }
        Message::LargeFileChunk {
            path,
            chunk_index,
            data,
        } => {
            debug!(
                "filesync: recv LargeFileChunk from {client_id}: path={path:?} chunk={chunk_index} size={} B",
                data.len()
            );
            if !view.can_edit(&path, false) {
                deny(
                    "large-file upload requires editor role",
                    vec![path.clone()],
                );
                engine.abort_large_file(&path);
                return Applied::ok();
            }
            match common::handle_recv_large_file_chunk(
                engine,
                &path,
                chunk_index,
                &data,
                client_id,
                "filesync",
            ) {
                Ok(_) => {
                    broadcast_to_others(
                        engine,
                        &shared.peers,
                        share_id,
                        client_id,
                        &Message::LargeFileChunk {
                            path,
                            chunk_index,
                            data,
                        },
                    );
                    Applied::ok()
                }
                Err(e) => {
                    error!("filesync: large_file_chunk from {client_id}: {e}");
                    engine.abort_large_file(&path);
                    Applied::failed()
                }
            }
        }
        Message::LargeFileEnd { path, final_hash } => {
            debug!("filesync: recv LargeFileEnd from {client_id}: path={path:?}");
            if !view.can_edit(&path, false) {
                deny(
                    "large-file upload requires editor role",
                    vec![path.clone()],
                );
                engine.abort_large_file(&path);
                return Applied::ok();
            }
            match common::handle_recv_large_file_end(
                engine, &path, final_hash, client_id, bus, "filesync",
            ) {
                Ok(LargeFileEndOutcome::Committed)
                | Ok(LargeFileEndOutcome::CommittedWithConflict(_)) => {
                    broadcast_to_others(
                        engine,
                        &shared.peers,
                        share_id,
                        client_id,
                        &Message::LargeFileEnd { path, final_hash },
                    );
                    Applied {
                        ok: true,
                        files: 1,
                        bytes: 0,
                    }
                }
                Ok(LargeFileEndOutcome::MissingChunks(indices)) => {
                    common::request_retransmit(conn, &path, indices, "filesync");
                    Applied::failed()
                }
                Err(e) => {
                    error!("filesync: large_file_end from {client_id}: {e}");
                    engine.abort_large_file(&path);
                    Applied::failed()
                }
            }
        }
        Message::Delete {
            paths,
            deleted_at_ms,
            deleter,
        } => {
            debug!(
                "filesync: recv Delete from {client_id}: {} path(s)",
                paths.len()
            );
            let (allowed, denied) = filter_delete_inbound(view, engine, &paths);
            if !denied.is_empty() {
                deny("delete requires editor role", denied);
            }
            if allowed.is_empty() {
                return Applied::ok();
            }
            let deleted_at_ms =
                common::clamp_future_stamp(deleted_at_ms, client_id, "delete", "filesync");
            let held_active = shared.holds.lock().active_inbound_paths(share_id);
            let absorbed: Vec<PathBuf> = if held_active.is_empty() {
                Vec::new()
            } else {
                shared.holds.lock().absorb_inbound_delete(
                    share_id,
                    &allowed,
                    deleted_at_ms,
                    &deleter,
                )
            };
            let allowed: Vec<PathBuf> = allowed
                .into_iter()
                .filter(|p| !absorbed.contains(p))
                .collect();
            if allowed.is_empty() {
                debug!(
                    "filesync: held {} delete path(s) from {client_id} under inbound tripwire",
                    absorbed.len()
                );
                return Applied::ok();
            }
            match common::handle_recv_delete_with_meta(
                engine,
                &allowed,
                deleted_at_ms,
                &deleter,
                client_id,
                bus,
                "filesync",
            ) {
                Ok(_) => {
                    broadcast_to_others(
                        engine,
                        &shared.peers,
                        share_id,
                        client_id,
                        &Message::Delete {
                            paths: allowed,
                            deleted_at_ms,
                            deleter,
                        },
                    );
                    Applied::ok()
                }
                Err(e) => {
                    error!("filesync: apply_deletes from {client_id}: {e}");
                    Applied::failed()
                }
            }
        }
        Message::Rename {
            from,
            to,
            action_ms,
        } => {
            debug!("filesync: recv Rename from {client_id}: {from:?} → {to:?}");
            if !rename_inbound_allowed(view, engine, &from, &to) {
                deny(
                    "rename requires editor role on both ends",
                    vec![from, to],
                );
                return Applied::ok();
            }
            let action_ms =
                common::clamp_future_stamp(action_ms, client_id, "rename", "filesync");
            match common::handle_recv_rename(
                engine, &from, &to, action_ms, client_id, bus, "filesync",
            ) {
                Ok(()) => {
                    broadcast_to_others(
                        engine,
                        &shared.peers,
                        share_id,
                        client_id,
                        &Message::Rename {
                            from,
                            to,
                            action_ms,
                        },
                    );
                    Applied::ok()
                }
                Err(e) => {
                    error!("filesync: apply_rename from {client_id}: {e}");
                    Applied::failed()
                }
            }
        }
        _ => Applied::ok(),
    }
}

fn client_recv_loop(
    client_id: String,
    client_fp: String,
    engine: Arc<SyncEngine>,
    conn: Arc<Connection>,
    shared: Shared,
    share_id: String,
    access: Arc<RwLock<AccessView>>,
) {
    debug!("filesync: recv loop started for {client_id}");
    let mut last_acked: u64 = 0;
    let mut chunk_failed = false;
    loop {
        match recv_with_heartbeat(&conn) {
            Ok(Message::TripwireReport {
                hold_id,
                count,
                sample,
            }) => {
                if let Err(e) = handle_tripwire_report(
                    &shared,
                    &share_id,
                    &client_fp,
                    &conn,
                    hold_id,
                    count,
                    sample,
                ) {
                    warn!("filesync: TripwireReport handling failed for {client_id}: {e}");
                }
            }
            Ok(Message::TripwireResolved { .. }) | Ok(Message::TripwireHold { .. }) => {}
            Ok(msg @ (Message::Bundle(_)
            | Message::LargeFileStart { .. }
            | Message::LargeFileChunk { .. }
            | Message::LargeFileEnd { .. }
            | Message::Delete { .. }
            | Message::Rename { .. })) => {
                let view = access.read().clone();
                let applied = apply_client_action(
                    &engine, &conn, &shared, &share_id, &view, &client_id, msg,
                );
                if !applied.ok {
                    chunk_failed = true;
                }
            }
            Ok(Message::ShareBind { .. }) => {
                let _ = reject_already_bound(&conn, "ShareBind");
                conn.shutdown();
                return;
            }
            Ok(Message::ShareListRequest) => {
                let _ = reject_already_bound(&conn, "ShareListRequest");
                conn.shutdown();
                return;
            }
            Ok(Message::ActionBatchEnd { upto_seq }) => {
                engine.flush_ledger();
                let ack_upto = if chunk_failed {
                    last_acked
                } else {
                    upto_seq.max(last_acked)
                };
                if chunk_failed {
                    debug!(
                        "filesync: partial ack ≤{ack_upto} to {client_id} (live chunk ≤{upto_seq} had failures)"
                    );
                }
                if !chunk_failed {
                    last_acked = ack_upto;
                }
                chunk_failed = false;
                if let Err(e) = conn.send(&Message::ActionBatchAck {
                    upto_seq: ack_upto,
                }) {
                    warn!("filesync: failed to ack action batch {ack_upto} for {client_id}: {e}");
                }
            }
            Ok(Message::ChangeAcknowledgment {
                bundle_id,
                sequence_numbers,
            }) => {
                debug!(
                    "filesync: recv ChangeAcknowledgment from {client_id}: bundle_id={} sequences={:?}",
                    bundle_id, sequence_numbers
                );
                let mut sent_bundles_lock = shared.sent_bundles.write();
                if let Some(bundle_tracking) = sent_bundles_lock.get_mut(&bundle_id) {
                    bundle_tracking.record_acknowledgment(&client_id);
                    debug!(
                        "filesync: bundle {} acknowledged by {} (total: {})",
                        bundle_id,
                        client_id,
                        bundle_tracking.acknowledged_by.len()
                    );
                } else {
                    debug!(
                        "filesync: received acknowledgment for unknown bundle {} from {}",
                        bundle_id, client_id
                    );
                }
            }
            Ok(Message::RequestChunks {
                ref path,
                ref chunk_indices,
            }) => {
                debug!(
                    "filesync: recv RequestChunks from {client_id}: path={path:?} {} chunk(s)",
                    chunk_indices.len()
                );
                handle_request_chunks(
                    &engine,
                    &access.read(),
                    &conn,
                    path,
                    chunk_indices,
                    &client_id,
                );
            }
            Ok(Message::PermissionDenied { .. })
            | Ok(Message::AccessChanged { .. })
            | Ok(Message::AccessRevoked { .. }) => {}
            Err(e) => {
                let kind = e.kind();
                if kind == io::ErrorKind::ConnectionAborted
                    || kind == io::ErrorKind::UnexpectedEof
                    || kind == io::ErrorKind::BrokenPipe
                {
                    debug!("filesync: {client_id} disconnected (kind={kind:?}): {e}");
                } else {
                    error!("filesync: recv from {client_id}: {e}");
                    debug!("filesync: connection error from {client_id} (kind={kind:?})");
                }
                return;
            }
            Ok(Message::InsufficientDiskSpace {
                available_bytes,
                required_bytes,
            }) => {
                error!(
                    "filesync: {client_id} reports insufficient disk space — \
                     {available_bytes} B available, {required_bytes} B required; disconnecting"
                );
                return;
            }
            Ok(other) => {
                warn!("filesync: unexpected message from {client_id} in live sync phase: {other:?}");
            }
        }
    }
}

/// Validate a `RequestChunks` path before touching the filesystem: safe
/// relative path, listed as a non-directory manifest entry, and a regular
/// non-symlink file opened through a `SafeRoot`. Callers additionally check
/// ACL visibility (`role_at >= Viewer`). Returns the open handle so the
/// caller does not repeat a path-based open (no TOCTOU swap).
fn chunk_request_open(engine: &SyncEngine, path: &PathBuf) -> Option<std::fs::File> {
    use bytehive_core::safefs::{reject_bh_component, EntryKind, RelPath, SafeRoot};
    if !crate::sync_engine::safe_relative(path) {
        return None;
    }
    let rp = RelPath::new(path).ok()?;
    reject_bh_component(&rp).ok()?;
    let manifest = engine.get_manifest();
    let is_listed_file = manifest
        .files
        .get(path)
        .map(|m| !m.is_dir)
        .unwrap_or(false);
    if !is_listed_file {
        return None;
    }
    let safe = SafeRoot::open(engine.root()).ok()?;
    match safe.metadata(&rp).ok().flatten() {
        Some(m) if m.kind == EntryKind::File => {}
        _ => return None,
    }
    safe.open_read(&rp).ok()
}

fn handle_request_chunks(
    engine: &SyncEngine,
    view: &AccessView,
    conn: &Connection,
    path: &PathBuf,
    chunk_indices: &[u32],
    _client_id: &str,
) {
    use std::io::{Read, Seek, SeekFrom};
    debug!(
        "filesync: retransmit {path:?} — {} chunk(s) requested",
        chunk_indices.len()
    );
    if !can_serve_chunks(view, path) {
        warn!("filesync: rejecting chunk request for non-visible path {path:?}");
        return;
    }
    let mut file = match chunk_request_open(engine, path) {
        Some(f) => f,
        None => {
            warn!("filesync: rejecting unsafe/unlisted chunk request for {path:?}");
            return;
        }
    };
    for &idx in chunk_indices {
        let offset = idx as u64 * FILE_CHUNK_SIZE as u64;
        if file.seek(SeekFrom::Start(offset)).is_err() {
            continue;
        }
        let mut data = vec![0u8; FILE_CHUNK_SIZE];
        let mut filled = 0;
        let mut io_err = false;
        while filled < FILE_CHUNK_SIZE {
            match file.read(&mut data[filled..]) {
                Ok(0) => break,
                Ok(n) => filled += n,
                Err(e) => {
                    error!("filesync: retransmit read chunk {idx} of {path:?}: {e}");
                    io_err = true;
                    break;
                }
            }
        }
        if filled == 0 || io_err {
            continue;
        }
        data.truncate(filled);
        match conn.send_with_heartbeat(&Message::LargeFileChunk {
            path: path.clone(),
            chunk_index: idx,
            data,
        }) {
            Ok(_) => {
                debug!("filesync: retransmitted chunk {idx} for {path:?} ({filled} B)");
            }
            Err(_) => break,
        }
    }
}

fn local_change_broadcaster(
    engine: Arc<SyncEngine>,
    peers: Arc<RwLock<HashMap<ShareId, HashMap<String, Peer>>>>,
    share_id: ShareId,
    fs_rx: Receiver<FsEvent>,
    bus: Option<Arc<MessageBus>>,
    stopped: Arc<AtomicBool>,
    sent_bundles: Arc<RwLock<HashMap<u64, BundleTracking>>>,
    shared: Shared,
) {
    let mut pending = PendingChanges::new();
    debug!("filesync server: local change broadcaster started for share {share_id}");

    loop {
        if stopped.load(Ordering::SeqCst) {
            break;
        }

        pending.periodic_rescan(&engine, "filesync server");
        if let Some(report) = pending.take_scan_report() {
            if let Some(rec) = check_scan_report_shared(&shared, &share_id, &report) {
                info!(
                    "filesync: server-rescan tripwire held {} delete(s) on share {share_id} (hold {})",
                    rec.count, rec.hold_id
                );
                pending.drop_held_deletes(&rec.paths);
            }
        }

        match fs_rx.recv_timeout(Duration::from_millis(DEBOUNCE_MS)) {
            Ok(event) => pending.collect_event(&engine, event),
            Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => {}
        }

        if pending.should_flush() {
            flush_local_changes(
                &engine,
                &peers,
                &share_id,
                &bus,
                &mut pending,
                &sent_bundles,
            );
        }
    }
}

fn flush_local_changes(
    engine: &Arc<SyncEngine>,
    peers: &Arc<RwLock<HashMap<ShareId, HashMap<String, Peer>>>>,
    share_id: &str,
    bus: &Option<Arc<MessageBus>>,
    pending: &mut PendingChanges,
    sent_bundles: &Arc<RwLock<HashMap<u64, BundleTracking>>>,
) {
    // Local live actions become live-action records before anything is relayed,
    // so relays carry a stamp newer than any tombstone the peers may hold.
    let rename_at = crate::ledger::now_ms();
    let renames = pending.take_renames();
    let mut actions = pending.take_live();
    actions.extend(renames.iter().map(|(_, to)| (to.clone(), rename_at)));
    engine.record_live_actions(&actions);

    let rn = renames.len();
    if rn > 0 {
        debug!("filesync server: broadcasting {} rename(s)", rn);
    }
    for (from, to) in renames {
        log::info!("filesync: server broadcast rename {from:?} → {to:?}");
        if let Some(ref bus) = bus {
            bus.publish(
                "filesync",
                "filesync.file_renamed",
                serde_json::json!({
                    "from": from,
                    "to":   to,
                    "node": engine.node_id(),
                    "share_id": share_id,
                }),
            );
        }
        broadcast_to_others(
            engine,
            peers,
            share_id,
            "",
            &Message::Rename {
                from,
                to,
                action_ms: rename_at,
            },
        );
    }

    let ready_paths = pending.take_ready();
    if !ready_paths.is_empty() {
        debug!(
            "filesync server: broadcasting {} ready path(s)",
            ready_paths.len()
        );
        broadcast_paths(engine, peers, share_id, bus, ready_paths, sent_bundles);
    }

    let stable_paths = pending.take_stable_changes(engine);
    if !stable_paths.is_empty() {
        debug!(
            "filesync server: broadcasting {} stable-change path(s)",
            stable_paths.len()
        );
        broadcast_paths(engine, peers, share_id, bus, stable_paths, sent_bundles);
    }

    if !pending.deletes.is_empty() {
        debug!(
            "filesync server: broadcasting {} delete(s)",
            pending.deletes.len()
        );
        let (paths, _, deleted_at_ms) = pending.take_deletes_with_engine(engine);
        if let Some(ref bus) = bus {
            bus.publish(
                "filesync",
                "filesync.file_deleted",
                serde_json::json!({ "paths": paths, "node": engine.node_id(), "share_id": share_id }),
            );
            bus.publish(
                "filesync",
                "filesync.incremental_stats",
                serde_json::json!({
                    "node":          engine.node_id(),
                    "peer":          "broadcast",
                    "share_id":      share_id,
                    "files_deleted": paths.len(),
                }),
            );
        }
        broadcast_to_others(
            engine,
            peers,
            share_id,
            "",
            &Message::Delete {
                paths,
                deleted_at_ms,
                deleter: engine.node_id().to_string(),
            },
        );
    }

    pending.reset_timer();
}

fn broadcast_paths(
    engine: &Arc<SyncEngine>,
    peers: &Arc<RwLock<HashMap<ShareId, HashMap<String, Peer>>>>,
    share_id: &str,
    bus: &Option<Arc<MessageBus>>,
    paths: Vec<PathBuf>,
    sent_bundles: &Arc<RwLock<HashMap<u64, BundleTracking>>>,
) {
    const BROADCAST_PIPELINE_DEPTH: usize = 128;
    if paths.is_empty() {
        return;
    }
    debug!(
        "filesync server: broadcast_paths — {} path(s) to {} peer(s)",
        paths.len(),
        peers
            .read()
            .get(share_id)
            .map(|b| b.len())
            .unwrap_or(0)
    );

    let (msg_tx, msg_rx) = bounded::<Message>(BROADCAST_PIPELINE_DEPTH);
    let root = engine.root().to_path_buf();
    let paths_for_thread = paths.clone();
    let engine_for_thread = engine.clone();
    std::thread::Builder::new()
        .name("broadcast-reader".into())
        .spawn(move || {
            let stamp_engine = engine_for_thread.clone();
            let stamp = move |rel: &std::path::Path, mtime: u64| {
                stamp_engine.wire_action_stamp(rel, mtime)
            };
            bundler::stream_messages(
                &root,
                &paths_for_thread,
                &msg_tx,
                Some(engine_for_thread),
                &stamp,
            )
        })
        .expect("spawn broadcast-reader");

    let mut total_files = 0usize;
    let mut total_bytes = 0u64;

    for msg in msg_rx {
        match &msg {
            Message::Bundle(bundle) => {
                if let Some(ref bus) = bus {
                    for fd in &bundle.files {
                        if !fd.metadata.is_dir {
                            total_files += 1;
                            total_bytes += fd.metadata.size;
                        }
                        bus.publish(
                            "filesync",
                            "filesync.file_changed",
                            serde_json::json!({
                                "path": fd.metadata.rel_path,
                                "node": engine.node_id(),
                                "share_id": share_id,
                            }),
                        );
                    }
                }

                let sequence_numbers: Vec<u64> = bundle
                    .files
                    .iter()
                    .map(|fd| fd.metadata.change_sequence)
                    .filter(|&seq| seq > 0)
                    .collect();

                if !sequence_numbers.is_empty() {
                    let mut sent_bundles_lock = sent_bundles.write();
                    sent_bundles_lock.insert(
                        bundle.bundle_id,
                        BundleTracking::new(bundle.bundle_id, sequence_numbers),
                    );
                }
            }

            Message::LargeFileStart { metadata, .. } => {
                if let Some(ref bus) = bus {
                    total_files += 1;
                    total_bytes += metadata.size;
                    bus.publish(
                        "filesync",
                        "filesync.file_changed",
                        serde_json::json!({
                            "path": metadata.rel_path,
                            "node": engine.node_id(),
                            "share_id": share_id,
                        }),
                    );
                }
            }
            _ => {}
        }
        broadcast_to_others(engine, peers, share_id, "", &msg);
    }

    if total_files > 0 {
        debug!(
            "filesync server: broadcast_paths complete — {} file(s) {} B",
            total_files, total_bytes
        );
        if let Some(ref bus) = bus {
            bus.publish(
                "filesync",
                "filesync.incremental_stats",
                serde_json::json!({
                    "node":          engine.node_id(),
                    "peer":          "broadcast",
                    "share_id":      share_id,
                    "files_changed": total_files,
                    "bytes_sent":    total_bytes,
                }),
            );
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
    let mut out: Vec<(PathBuf, u64, String)> = Vec::with_capacity(ledger.len());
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

/// Broadcast one message to all *other* peers of `share_id`, filtering and
/// translating it per peer visibility (outbound ACL enforcement) before
/// serialising. `sender_id` is the originating random conn id ("" for local
/// server changes); peers are keyed by conn id, never by client node_id.
fn broadcast_to_others(
    engine: &Arc<SyncEngine>,
    peers: &Arc<RwLock<HashMap<ShareId, HashMap<String, Peer>>>>,
    share_id: &str,
    sender_id: &str,
    msg: &Message,
) {
    let targets: Vec<(String, Sender<Option<Frame>>, AccessView)> = {
        let peers_guard = peers.read();
        let Some(bucket) = peers_guard.get(share_id) else {
            return;
        };
        bucket
            .iter()
            .filter(|(id, _)| id.as_str() != sender_id)
            .map(|(id, p)| {
                (
                    id.clone(),
                    p.broadcast_tx.clone(),
                    p.access.read().clone(),
                )
            })
            .collect()
    };
    if targets.is_empty() {
        return;
    }

    for (id, tx, view) in targets {
        let outs = filter_message_for_peer(engine, &view, msg);
        for out in outs {
            let frame = match crate::protocol::serialise_message(&out) {
                Ok(f) => Arc::new(f),
                Err(e) => {
                    error!("filesync: broadcast serialise error: {e}");
                    continue;
                }
            };
            match tx.try_send(Some(frame)) {
                Ok(_) => {}
                Err(TrySendError::Full(_)) => {
                    warn!("filesync: broadcast to {id} dropped (queue full)");
                }
                Err(TrySendError::Disconnected(_)) => {
                    log::debug!("filesync: broadcast to {id} skipped (peer disconnecting)");
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/unit_test_server_chunk_guard.rs"]
mod chunk_guard_tests;
