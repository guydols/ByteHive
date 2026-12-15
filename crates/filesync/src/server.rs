use crate::bundler;
use crate::cert_fingerprint;
use crate::common::{self, LargeFileEndOutcome, PendingChanges};
use crate::known_hosts::{ClientStatus, KnownClients};
use crate::ledger::DeletionLedger;
use crate::manifest;
use crate::protocol::*;
use crate::sync_engine::SyncEngine;
use crate::transport::{Connection, Frame, HEARTBEAT_POLL_SECS};
use crate::watcher::{self, FsEvent};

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

struct Peer {
    broadcast_tx: Sender<Option<Frame>>,
    conn: Arc<Connection>,
}

pub struct Server {
    engine: Arc<SyncEngine>,
    bind_addr: String,
    bus: Option<Arc<MessageBus>>,
    known_clients: Arc<Mutex<KnownClients>>,
    stopped: Arc<AtomicBool>,
    peers: Arc<RwLock<HashMap<String, Peer>>>,
    active_conns: Arc<RwLock<Vec<Arc<Connection>>>>,
    tls_config: Arc<rustls::ServerConfig>,
    sent_bundles: Arc<RwLock<HashMap<u64, BundleTracking>>>,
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

impl Server {
    pub fn new(
        engine: Arc<SyncEngine>,
        bind_addr: String,
        bus: Arc<MessageBus>,
        known_clients: Arc<Mutex<KnownClients>>,
        tls_config: Arc<rustls::ServerConfig>,
    ) -> Self {
        Self {
            engine,
            bind_addr,
            bus: Some(bus),
            known_clients,
            stopped: Arc::new(AtomicBool::new(false)),
            peers: Arc::new(RwLock::new(HashMap::new())),
            active_conns: Arc::new(RwLock::new(Vec::new())),
            tls_config,
            sent_bundles: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub fn shutdown(&self) {
        self.stopped.store(true, Ordering::SeqCst);

        {
            let peers = self.peers.read();
            for peer in peers.values() {
                peer.conn.shutdown();
                let _ = peer.broadcast_tx.try_send(None);
            }
        }

        {
            let conns = self.active_conns.read();
            for conn in conns.iter() {
                conn.shutdown();
            }
        }
    }

    pub fn run(&self) -> io::Result<()> {
        let listener = TcpListener::bind(&self.bind_addr)?;
        listener.set_nonblocking(true)?;
        self.run_with_listener(listener)
    }

    pub fn run_with_listener(&self, listener: TcpListener) -> io::Result<()> {
        let (fs_tx, fs_rx) = bounded::<FsEvent>(4096);
        let _watcher = watcher::start_watcher(self.engine.root().into(), fs_tx).map_err(|e| {
            error!("filesync server: watcher failed to start: {e}");
            e
        })?;

        let eng = self.engine.clone();
        let peers = self.peers.clone();
        let bus = self.bus.clone();
        let stopped = self.stopped.clone();
        let sent_bundles = self.sent_bundles.clone();
        thread::Builder::new()
            .name("srv-watcher-broadcast".into())
            .spawn(move || {
                local_change_broadcaster(eng, peers, fs_rx, bus, stopped, sent_bundles)
            })?;

        info!("filesync server listening on {} (TLS 1.3)", self.bind_addr);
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
                    let eng = self.engine.clone();
                    let bus = self.bus.clone();
                    let peers = self.peers.clone();
                    let active_conns = self.active_conns.clone();
                    let known_clients = self.known_clients.clone();
                    let tls = self.tls_config.clone();
                    let sent_bundles = self.sent_bundles.clone();
                    thread::Builder::new()
                        .name(format!("srv-client-{addr}"))
                        .spawn(move || {
                            if let Err(e) = handle_client(
                                stream,
                                addr.to_string(),
                                eng,
                                peers,
                                active_conns,
                                bus,
                                known_clients,
                                tls,
                                sent_bundles,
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
            Ok(msg) => return Ok(msg),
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

fn handle_client(
    stream: TcpStream,
    addr: String,
    engine: Arc<SyncEngine>,
    peers: Arc<RwLock<HashMap<String, Peer>>>,
    active_conns: Arc<RwLock<Vec<Arc<Connection>>>>,
    bus: Option<Arc<MessageBus>>,
    known_clients: Arc<Mutex<KnownClients>>,
    tls_config: Arc<rustls::ServerConfig>,
    sent_bundles: Arc<RwLock<HashMap<u64, BundleTracking>>>, // Add this parameter
) -> io::Result<()> {
    let conn = Arc::new(Connection::new_server(stream, tls_config)?);
    debug!("filesync: TLS handshake complete with new client");

    let client_fp = match &conn.peer_cert {
        Some(der) => cert_fingerprint(der),
        None => {
            warn!("filesync: client at {addr} did not present a certificate — rejecting");
            let _ = conn.send(&Message::Rejected {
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

    let client_id = match recv_with_heartbeat(&conn)? {
        Message::Hello {
            node_id,
            protocol_version,
            ..
        } => {
            if protocol_version != PROTOCOL_VERSION {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "filesync: protocol version mismatch — \
                         server={PROTOCOL_VERSION}, client={protocol_version}"
                    ),
                ));
            }
            debug!("filesync: received Hello from {node_id} proto={protocol_version}");

            let (status, is_new, label) = {
                let mut kc = known_clients.lock();
                let is_new = kc.upsert_pending(&node_id, &client_fp, &addr);
                let status = kc.status(&client_fp).unwrap_or(ClientStatus::Pending);
                let label = kc
                    .get(&client_fp)
                    .map(|c| c.label.clone())
                    .unwrap_or_default();
                (status, is_new, label)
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
                        if let Some(ref bus) = bus {
                            bus.publish(
                                "filesync",
                                "filesync.client_approval_needed",
                                serde_json::json!({
                                    "node_id":     node_id,
                                    "fingerprint": client_fp,
                                    "addr":        addr,
                                }),
                            );
                        }
                    } else {
                        debug!(
                            "filesync: client {who} still pending (fp: {}…)",
                            &client_fp[..16]
                        );
                    }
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
                    let _ = conn.send(&Message::Rejected {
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
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "filesync: expected Hello as first message",
            ))
        }
    };

    conn.send(&Message::Hello {
        node_id: engine.node_id().to_string(),
        protocol_version: PROTOCOL_VERSION,
        credential: None,
    })?;
    debug!("filesync: sent Hello response to {client_id}");

    // ---- Deletion-ledger exchange (server speaks first, client replies) ----
    conn.send(&Message::LedgerExchange {
        entries: engine.ledger_entries(),
    })?;
    debug!("filesync: sent LedgerExchange to {client_id}");
    let peer_ledger_entries = match recv_with_heartbeat(&conn)? {
        Message::LedgerExchange { entries } => entries,
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "filesync: expected LedgerExchange",
            ))
        }
    };
    let merged = engine.merge_ledger(peer_ledger_entries);
    debug!("filesync: merged {merged} tombstone(s) from {client_id}");
    // NOTE: LedgerAck intentionally not sent — no side reads it.

    // ---- Action-journal drain: the client's offline/live actions are applied
    // before manifests are compared, so a copy this client deleted or renamed
    // is not sent back to it. Ends at the client's ManifestExchange.
    let remote = recv_action_drain(&client_id, &engine, &conn, &peers, &bus)?;
    let r_files = remote.files.values().filter(|m| !m.is_dir).count();
    let r_dirs = remote.files.values().filter(|m| m.is_dir).count();
    debug!(
        "filesync: {client_id} manifest — {} file(s) {} dir(s)",
        r_files, r_dirs
    );

    let cached = engine.get_manifest();
    let local = if cached.files.is_empty() {
        debug!("filesync: no cached manifest yet, running full scan for {client_id}");
        engine.scan()?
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
    conn.send(&Message::ManifestExchange(local.clone()))?;
    debug!("filesync: sent ManifestExchange to {client_id}");

    let bytes_from_client: u64 = manifest::compute_send_list(&remote, &local, false)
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

    let raw_to_client = manifest::compute_send_list(&local, &remote, true);
    let snap = engine.ledger_snapshot();
    let (to_client, recreated) =
        manifest::filter_resurrected(raw_to_client.clone(), &local, Some(&snap));
    // Tombstone wins over our stale copy: converge by deleting locally while
    // preserving the original tombstone stamp (never re-stamp here).
    {
        let send_set: HashSet<&PathBuf> = to_client.iter().collect();
        for path in raw_to_client.iter().filter(|p| !send_set.contains(p)) {
            if let Some(tomb) = snap.get(path) {
                debug!("filesync: tombstone wins for {path:?} — deleting local stale copy");
                engine.apply_deletes(&[path.clone()], tomb.deleted_at_ms, &tomb.deleter_node)?;
            }
        }
    }
    // Refresh: veto step changed disk + manifest.
    let local = engine.get_manifest();
    // Tell the peer about deletes it missed while offline.
    for (path, deleted_at_ms, deleter) in compute_deletes_to_push(&local, &remote, &snap) {
        debug!("filesync: pushing missed delete {path:?} to {client_id}");
        conn.send(&Message::Delete {
            paths: vec![path],
            deleted_at_ms,
            deleter,
        })?;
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
            Message::Bundle(b) => {
                let n_files = b.files.iter().filter(|f| !f.metadata.is_dir).count();
                let b_bytes: u64 = b.files.iter().map(|f| f.metadata.size).sum();
                debug!(
                    "filesync: initial recv Bundle from {client_id}: bundle_id={} files={} size={} B",
                    b.bundle_id, n_files, b_bytes
                );
                let n = engine.apply_bundle(&b)?.written;
                for fd in &b.files {
                    if !fd.metadata.is_dir {
                        files_received += 1;
                        bytes_received += fd.metadata.size;
                    }
                }
                info!("filesync: initial sync +{n} file(s) from {client_id}");
                common::publish_changed(&bus, &b, &client_id);
                broadcast_to_others(&peers, &client_id, &Message::Bundle(b));
            }
            Message::LargeFileStart {
                ref metadata,
                total_chunks,
                action_ms,
            } => {
                debug!(
                    "filesync: initial recv LargeFileStart from {client_id}: path={:?} size={} B chunks={}",
                    metadata.rel_path, metadata.size, total_chunks
                );
                engine.begin_large_file_with_action(metadata.clone(), total_chunks, action_ms)?;
                broadcast_to_others(
                    &peers,
                    &client_id,
                    &Message::LargeFileStart {
                        metadata: metadata.clone(),
                        total_chunks,
                        action_ms,
                    },
                );
            }
            Message::LargeFileChunk {
                ref path,
                chunk_index,
                ref data,
            } => {
                debug!(
                    "filesync: initial recv LargeFileChunk from {client_id}: path={path:?} chunk={chunk_index} size={} B",
                    data.len()
                );
                bytes_received += data.len() as u64;
                let msg = Message::LargeFileChunk {
                    path: path.clone(),
                    chunk_index,
                    data: data.clone(),
                };
                match engine.receive_large_file_chunk(path, chunk_index, data) {
                    Ok(crate::sync_engine::ChunkResult::ReadyToCommit(hash)) => {
                        broadcast_to_others(&peers, &client_id, &msg);
                        match engine.commit_large_file(path, hash) {
                            Ok(_) => info!("filesync: initial sync large file committed {path:?} from {client_id} (after retransmit)"),
                            Err(e) => error!("filesync: initial sync commit after retransmit: {e}"),
                        }
                    }
                    Ok(crate::sync_engine::ChunkResult::Pending) => {
                        broadcast_to_others(&peers, &client_id, &msg);
                    }
                    Err(e) => {
                        error!("filesync: initial sync large_file_chunk from {client_id}: {e}")
                    }
                }
            }
            Message::LargeFileEnd {
                ref path,
                final_hash,
            } => {
                debug!("filesync: initial recv LargeFileEnd from {client_id}: path={path:?}");
                match engine.finish_large_file(path, final_hash) {
                    Ok(crate::sync_engine::FinishResult::Committed) => {
                        files_received += 1;
                        info!(
                            "filesync: initial sync large file committed {path:?} from {client_id}"
                        );
                        if let Some(ref bus) = bus {
                            bus.publish(
                                "filesync",
                                "filesync.file_changed",
                                serde_json::json!({ "path": path, "node": client_id }),
                            );
                        }
                        broadcast_to_others(
                            &peers,
                            &client_id,
                            &Message::LargeFileEnd {
                                path: path.clone(),
                                final_hash,
                            },
                        );
                    }
                    Ok(crate::sync_engine::FinishResult::CommittedWithConflict(ci)) => {
                        files_received += 1;
                        warn!(
                            "filesync: initial sync large file committed {path:?} from {client_id} \
                             (conflict copy: {:?})",
                            ci.conflict_copy_path
                        );
                        if let Some(ref bus) = bus {
                            bus.publish(
                                "filesync",
                                "filesync.conflict_copy",
                                serde_json::json!({
                                    "original":      ci.original_path,
                                    "conflict_copy": ci.conflict_copy_path,
                                    "peer":          client_id,
                                }),
                            );
                            bus.publish(
                                "filesync",
                                "filesync.file_changed",
                                serde_json::json!({ "path": path, "node": client_id }),
                            );
                        }
                        broadcast_to_others(
                            &peers,
                            &client_id,
                            &Message::LargeFileEnd {
                                path: path.clone(),
                                final_hash,
                            },
                        );
                    }
                    Ok(crate::sync_engine::FinishResult::MissingChunks(indices)) => {
                        warn!(
                            "filesync: initial sync {path:?} missing {} chunk(s), requesting retransmit",
                            indices.len()
                        );
                        if let Err(e) = conn.send(&Message::RequestChunks {
                            path: path.clone(),
                            chunk_indices: indices,
                        }) {
                            error!("filesync: initial sync send RequestChunks: {e}");
                        }
                    }
                    Err(e) => error!("filesync: initial sync large_file_end from {client_id}: {e}"),
                }
            }
            Message::Delete {
                paths,
                deleted_at_ms,
                deleter,
            } => {
                debug!(
                    "filesync: initial recv Delete from {client_id}: {} path(s)",
                    paths.len()
                );
                match common::handle_recv_delete_with_meta(
                    &engine,
                    &paths,
                    deleted_at_ms,
                    &deleter,
                    &client_id,
                    &bus,
                    "filesync",
                ) {
                    Ok(_) => broadcast_to_others(
                        &peers,
                        &client_id,
                        &Message::Delete {
                            paths,
                            deleted_at_ms,
                            deleter,
                        },
                    ),
                    Err(e) => {
                        error!("filesync: initial sync apply_deletes from {client_id}: {e}")
                    }
                }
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
                return Err(io::Error::new(
                    io::ErrorKind::StorageFull,
                    format!(
                        "filesync: client {client_id} out of disk space: \
                         {available_bytes} B available, {required_bytes} B required"
                    ),
                ));
            }
            _ => {
                warn!("filesync: unexpected message during initial sync from {client_id}");
            }
        }
    }

    let peer_count = peers.read().len() + 1;
    if let Some(ref bus) = bus {
        bus.publish(
            "filesync",
            "filesync.sync_stats",
            serde_json::json!({
                "node":                    engine.node_id(),
                "peer":                    client_id,
                "role":                    "server",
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
                "connected_peers": peer_count,
                "files_exchanged": files_sent_to_client + files_received,
                "bytes_exchanged": bytes_sent_to_client + bytes_received,
            }),
        );
    }
    debug!("filesync: bus events published for {client_id} (peer_count={peer_count})");

    let (bcast_tx, bcast_rx) = bounded::<Option<Frame>>(CLIENT_BROADCAST_DEPTH);
    peers.write().insert(
        client_id.clone(),
        Peer {
            broadcast_tx: bcast_tx,
            conn: conn.clone(),
        },
    );

    debug!("filesync: spawning broadcast-fwd and recv threads for {client_id}");
    let conn_fwd = conn.clone();
    let fwd_handle = thread::Builder::new()
        .name(format!("srv-bcast-fwd-{client_id}"))
        .spawn(move || loop {
            match bcast_rx.recv_timeout(Duration::from_secs(HEARTBEAT_POLL_SECS)) {
                Ok(Some(frame)) => {
                    // Heartbeat-aware forward: slow-link backpressure polls
                    // liveness instead of stalling into a false timeout.
                    if conn_fwd.send_frame_with_heartbeat(frame).is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(crossbeam_channel::RecvTimeoutError::Timeout) => {
                    // Idle window: send Ping if due; break so the peer is
                    // cleaned up when the heartbeat times out.
                    if conn_fwd.heartbeat_maintenance().is_err() {
                        break;
                    }
                }
                Err(crossbeam_channel::RecvTimeoutError::Disconnected) => break,
            }
        })?;

    let (done_tx, done_rx) = bounded::<()>(1);
    let eng_r = engine.clone();
    let conn_r = conn.clone();
    let peers_r = peers.clone();
    let bus_r = bus.clone();
    let cid = client_id.clone();
    let recv_handle = thread::Builder::new()
        .name(format!("srv-recv-{client_id}"))
        .spawn(move || {
            client_recv_loop(cid, eng_r, conn_r, peers_r, bus_r, sent_bundles);
            let _ = done_tx.send(());
        })?;

    let _ = done_rx.recv();
    debug!("filesync: {client_id} recv thread done, removing from peer map");

    peers.write().remove(&client_id);
    debug!(
        "filesync: {client_id} removed from peer map ({} peers remaining)",
        peers.read().len()
    );

    conn.shutdown();
    recv_handle.join().ok();
    fwd_handle.join().ok();

    Ok(())
}

/// Receives the client's action-journal drain. It ends at the client's
/// ManifestExchange (sent after the drain). Each `ActionBatchEnd` is
/// acknowledged only up to the contiguous-applied prefix of its chunk: a
/// message whose apply failed (or a large file still missing chunks) stops
/// the prefix, and the ack carries the last-ok seq so the client redelivers
/// from there. The ledger is persisted before every ack.
fn recv_action_drain(
    client_id: &str,
    engine: &Arc<SyncEngine>,
    conn: &Arc<Connection>,
    peers: &Arc<RwLock<HashMap<String, Peer>>>,
    bus: &Option<Arc<MessageBus>>,
) -> io::Result<Manifest> {
    let mut last_acked: u64 = 0;
    let mut chunk_failed = false;
    loop {
        match recv_with_heartbeat(conn)? {
            Message::ManifestExchange(m) => return Ok(m),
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
                if !apply_client_action(engine, conn, peers, bus, client_id, msg) {
                    chunk_failed = true;
                }
            }
            other => {
                warn!("filesync: unexpected message during action drain from {client_id}: {other:?}");
            }
        }
    }
}

/// Applies one client-originated action (live or journal drain) and relays
/// it to the other peers, keeping the action stamp so they judge it the same.
///
/// Returns `true` when the action was applied (relayed), `false` when it
/// failed or is incomplete (`LargeFileEnd` with missing chunks: the
/// retransmit is requested but the chunk must NOT be acknowledged past this
/// message). Callers use this to track the contiguous-applied prefix each
/// `ActionBatchAck` may cover. Peer-supplied stamps are clamped (see
/// [`common::clamp_future_stamp`]) before applying *and* relaying so a
/// fabricated far-future stamp never reaches other peers.
fn apply_client_action(
    engine: &Arc<SyncEngine>,
    conn: &Arc<Connection>,
    peers: &Arc<RwLock<HashMap<String, Peer>>>,
    bus: &Option<Arc<MessageBus>>,
    client_id: &str,
    msg: Message,
) -> bool {
    match msg {
        Message::Bundle(mut b) => {
            let n_files = b.files.iter().filter(|f| !f.metadata.is_dir).count();
            let b_bytes: u64 = b.files.iter().map(|f| f.metadata.size).sum();
            debug!(
                "filesync: recv Bundle from {client_id}: bundle_id={} files={} size={} B",
                b.bundle_id, n_files, b_bytes
            );
            common::clamp_bundle(&mut b, client_id, "filesync");
            match common::handle_recv_bundle(engine, &b, client_id, bus, "filesync") {
                Ok(_) => {
                    broadcast_to_others(peers, client_id, &Message::Bundle(b));
                    true
                }
                Err(e) => {
                    error!("filesync: apply_bundle from {client_id}: {e}");
                    false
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
                        peers,
                        client_id,
                        &Message::LargeFileStart {
                            metadata,
                            total_chunks,
                            action_ms,
                        },
                    );
                    true
                }
                Err(e) => {
                    error!("filesync: large_file_start from {client_id}: {e}");
                    false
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
                        peers,
                        client_id,
                        &Message::LargeFileChunk {
                            path,
                            chunk_index,
                            data,
                        },
                    );
                    true
                }
                Err(e) => {
                    error!("filesync: large_file_chunk from {client_id}: {e}");
                    false
                }
            }
        }
        Message::LargeFileEnd { path, final_hash } => {
            debug!("filesync: recv LargeFileEnd from {client_id}: path={path:?}");
            match common::handle_recv_large_file_end(
                engine, &path, final_hash, client_id, bus, "filesync",
            ) {
                Ok(LargeFileEndOutcome::Committed)
                | Ok(LargeFileEndOutcome::CommittedWithConflict(_)) => {
                    broadcast_to_others(
                        peers,
                        client_id,
                        &Message::LargeFileEnd { path, final_hash },
                    );
                    true
                }
                Ok(LargeFileEndOutcome::MissingChunks(indices)) => {
                    // Incomplete file: request the missing chunks and report
                    // failure so the ack does NOT advance past it.
                    common::request_retransmit(conn, &path, indices, "filesync");
                    false
                }
                Err(e) => {
                    error!("filesync: large_file_end from {client_id}: {e}");
                    false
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
            let deleted_at_ms =
                common::clamp_future_stamp(deleted_at_ms, client_id, "delete", "filesync");
            match common::handle_recv_delete_with_meta(
                engine,
                &paths,
                deleted_at_ms,
                &deleter,
                client_id,
                bus,
                "filesync",
            ) {
                Ok(_) => {
                    broadcast_to_others(
                        peers,
                        client_id,
                        &Message::Delete {
                            paths,
                            deleted_at_ms,
                            deleter,
                        },
                    );
                    true
                }
                Err(e) => {
                    error!("filesync: apply_deletes from {client_id}: {e}");
                    false
                }
            }
        }
        Message::Rename {
            from,
            to,
            action_ms,
        } => {
            debug!("filesync: recv Rename from {client_id}: {from:?} → {to:?}");
            let action_ms =
                common::clamp_future_stamp(action_ms, client_id, "rename", "filesync");
            match common::handle_recv_rename(
                engine, &from, &to, action_ms, client_id, bus, "filesync",
            ) {
                Ok(()) => {
                    broadcast_to_others(
                        peers,
                        client_id,
                        &Message::Rename {
                            from,
                            to,
                            action_ms,
                        },
                    );
                    true
                }
                Err(e) => {
                    error!("filesync: apply_rename from {client_id}: {e}");
                    false
                }
            }
        }
        _ => true,
    }
}

fn client_recv_loop(
    client_id: String,
    engine: Arc<SyncEngine>,
    conn: Arc<Connection>,
    peers: Arc<RwLock<HashMap<String, Peer>>>,
    bus: Option<Arc<MessageBus>>,
    sent_bundles: Arc<RwLock<HashMap<u64, BundleTracking>>>, // Add this parameter
) {
    debug!("filesync: recv loop started for {client_id}");
    // Contiguous-applied prefix for the live journal chunks (same contract
    // as the drain handler above): a failed message pins the next ack to
    // `last_acked` so the client redelivers from there.
    let mut last_acked: u64 = 0;
    let mut chunk_failed = false;
    loop {
        match recv_with_heartbeat(&conn) {
            Ok(msg @ (Message::Bundle(_)
            | Message::LargeFileStart { .. }
            | Message::LargeFileChunk { .. }
            | Message::LargeFileEnd { .. }
            | Message::Delete { .. }
            | Message::Rename { .. })) => {
                if !apply_client_action(&engine, &conn, &peers, &bus, &client_id, msg) {
                    chunk_failed = true;
                }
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

                // Record the acknowledgment
                let mut sent_bundles_lock = sent_bundles.write();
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
                handle_request_chunks(&engine, &conn, path, chunk_indices, &client_id);
            }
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
            _ => {
                warn!("filesync: unexpected message from {client_id} in live sync phase");
            }
        }
    }
}

/// Validate a `RequestChunks` path before touching the filesystem: safe
/// relative path, listed as a non-directory manifest entry, and a regular
/// non-symlink file opened through a `SafeRoot`. Returns the open handle so
/// the caller does not repeat a path-based open (no TOCTOU swap).
fn chunk_request_open(
    engine: &SyncEngine,
    path: &PathBuf,
) -> Option<std::fs::File> {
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

#[cfg(test)]
fn chunk_request_allowed(engine: &SyncEngine, path: &PathBuf) -> bool {
    chunk_request_open(engine, path).is_some()
}

fn handle_request_chunks(
    engine: &SyncEngine,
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
    // Only serve regular files that are safe relative paths and present in
    // the manifest. Never follow symlinks; open once via SafeRoot.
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
    peers: Arc<RwLock<HashMap<String, Peer>>>,
    fs_rx: Receiver<FsEvent>,
    bus: Option<Arc<MessageBus>>,
    stopped: Arc<AtomicBool>,
    sent_bundles: Arc<RwLock<HashMap<u64, BundleTracking>>>, // Add this parameter
) {
    let mut pending = PendingChanges::new();
    debug!("filesync server: local change broadcaster started");

    loop {
        if stopped.load(Ordering::SeqCst) {
            break;
        }

        pending.periodic_rescan(&engine, "filesync server");

        match fs_rx.recv_timeout(Duration::from_millis(DEBOUNCE_MS)) {
            Ok(event) => pending.collect_event(&engine, event),
            Err(RecvTimeoutError::Disconnected) => break,
            Err(RecvTimeoutError::Timeout) => {}
        }

        if pending.should_flush() {
            // debug!("filesync server: flushing local changes");
            flush_local_changes(&engine, &peers, &bus, &mut pending, &sent_bundles);
        }
    }
}

fn flush_local_changes(
    engine: &Arc<SyncEngine>,
    peers: &Arc<RwLock<HashMap<String, Peer>>>,
    bus: &Option<Arc<MessageBus>>,
    pending: &mut PendingChanges,
    sent_bundles: &Arc<RwLock<HashMap<u64, BundleTracking>>>, // Add this parameter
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
                }),
            );
        }
        broadcast_to_others(
            peers,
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
        broadcast_paths(engine, peers, bus, ready_paths, sent_bundles);
    }

    let stable_paths = pending.take_stable_changes(engine);
    if !stable_paths.is_empty() {
        debug!(
            "filesync server: broadcasting {} stable-change path(s)",
            stable_paths.len()
        );
        broadcast_paths(engine, peers, bus, stable_paths, sent_bundles);
    }

    if !pending.deletes.is_empty() {
        debug!(
            "filesync server: broadcasting {} delete(s)",
            pending.deletes.len()
        );
        // Single batch stamp shared between ledger + wire (no re-stamp).
        let (paths, _, deleted_at_ms) = pending.take_deletes_with_engine(engine);
        if let Some(ref bus) = bus {
            bus.publish(
                "filesync",
                "filesync.file_deleted",
                serde_json::json!({ "paths": paths, "node": engine.node_id() }),
            );
            bus.publish(
                "filesync",
                "filesync.incremental_stats",
                serde_json::json!({
                    "node":          engine.node_id(),
                    "peer":          "broadcast",
                    "files_deleted": paths.len(),
                }),
            );
        }
        broadcast_to_others(
            peers,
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
    peers: &Arc<RwLock<HashMap<String, Peer>>>,
    bus: &Option<Arc<MessageBus>>,
    paths: Vec<PathBuf>,
    sent_bundles: &Arc<RwLock<HashMap<u64, BundleTracking>>>, // Add this parameter
) {
    const BROADCAST_PIPELINE_DEPTH: usize = 128;
    if paths.is_empty() {
        return;
    }
    debug!(
        "filesync server: broadcast_paths — {} path(s) to {} peer(s)",
        paths.len(),
        peers.read().len()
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
                                "node": engine.node_id()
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
                            "node": engine.node_id()
                        }),
                    );
                }
            }
            _ => {}
        }
        broadcast_to_others(peers, "", &msg);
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
    // At most one entry per tombstone.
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

fn broadcast_to_others(peers: &Arc<RwLock<HashMap<String, Peer>>>, sender_id: &str, msg: &Message) {    let peers = peers.read();
    if peers.is_empty() {
        return;
    }

    let frame = match crate::protocol::serialise_message(msg) {
        Ok(f) => Arc::new(f),
        Err(e) => {
            error!("filesync: broadcast serialise error: {e}");
            return;
        }
    };

    for (id, peer) in peers.iter() {
        if id == sender_id {
            continue;
        }
        match peer.broadcast_tx.try_send(Some(frame.clone())) {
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

#[cfg(test)]
mod chunk_guard_tests {
    use super::*;
    use crate::exclusions::{ExclusionConfig, Exclusions};
    use std::sync::Arc;

    fn engine_with_root(root: std::path::PathBuf) -> SyncEngine {
        let ex = Arc::new(Exclusions::compile(&ExclusionConfig::default()));
        SyncEngine::new(root, "n".into(), ex)
    }

    #[test]
    fn chunk_request_rejects_traversal_absolute_and_unlisted() {
        let base = std::env::temp_dir().join(format!("bh_chunk_guard_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("root");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(base.join("outside.txt"), b"secret").unwrap();
        std::fs::write(root.join("ok.txt"), b"ok").unwrap();
        let eng = engine_with_root(root.clone());
        eng.scan().unwrap();

        assert!(chunk_request_allowed(&eng, &PathBuf::from("ok.txt")));
        assert!(!chunk_request_allowed(&eng, &PathBuf::from("../outside.txt")));
        assert!(!chunk_request_allowed(&eng, &PathBuf::from("../../etc/passwd")));
        assert!(!chunk_request_allowed(&eng, &base.join("outside.txt")));
        assert!(!chunk_request_allowed(&eng, &PathBuf::from("unlisted.txt")));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink(base.join("outside.txt"), root.join("link.txt")).unwrap();
            // Even if a symlink were somehow listed, the file-type check rejects it.
            let mut m = eng.get_manifest();
            m.files.insert(
                PathBuf::from("link.txt"),
                crate::protocol::FileMetadata {
                    rel_path: PathBuf::from("link.txt"),
                    size: 6,
                    modified_ms: 0,
                    hash: [0u8; 32],
                    is_dir: false,
                    change_sequence: 0,
                },
            );
            assert!(!chunk_request_allowed(&eng, &PathBuf::from("link.txt")));
        }
        let _ = std::fs::remove_dir_all(&base);
    }
}
