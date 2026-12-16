#![allow(dead_code)]
//! Shared raw-protocol test helpers for Phase 4b tests.

use std::collections::HashMap;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use bytehive_core::config::{FrameworkConfig, GrantDef, ShareDef};
use bytehive_core::safefs::{write_marker, MarkerState, ShareMarker};
use bytehive_core::shares::{Role, ShareStore};
use bytehive_core::users::UserStore;
use bytehive_core::MessageBus;
use bytehive_filesync::app::{build_client_tls_config, build_server_tls_config};
use bytehive_filesync::exclusions::{ExclusionConfig, Exclusions};
use bytehive_filesync::known_hosts::{ClientStatus, KnownClients};
use bytehive_filesync::protocol::*;
use bytehive_filesync::server::{Server, ShareRegistry};
use bytehive_filesync::sync_engine::{SyncEngine, SyncEngineConfig};
use bytehive_filesync::transport::Connection;
use bytehive_filesync::{cert_fingerprint, timestamp_id};
use parking_lot::{Mutex, RwLock};

pub fn tmp_dir(label: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("bh_4b_{label}_{:x}", timestamp_id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

pub fn make_share_root(parent: &Path, dir_name: &str, id: &str, state: MarkerState) -> PathBuf {
    let root = parent.join(dir_name);
    std::fs::create_dir_all(&root).unwrap();
    write_marker(
        &root,
        &ShareMarker {
            share_id: id.into(),
            state,
        },
    )
    .unwrap();
    root
}

pub fn share_def(id: &str, name: &str, root: &Path) -> ShareDef {
    ShareDef {
        id: id.into(),
        name: name.into(),
        path: root.to_string_lossy().into_owned(),
        owner: "admin".into(),
    }
}

pub fn grant(share_id: &str, principal: &str, role: &str, prefix: &str) -> GrantDef {
    GrantDef {
        share_id: share_id.into(),
        principal_type: "user".into(),
        principal: principal.into(),
        role: role.into(),
        prefix: prefix.into(),
    }
}

pub struct TestServer {
    pub server: Arc<Server>,
    pub addr: String,
    pub shares: Arc<ShareStore>,
    pub engines: HashMap<String, Arc<SyncEngine>>,
    pub dir: PathBuf,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.server.shutdown();
        thread::sleep(Duration::from_millis(60));
    }
}

pub fn start_server(
    dir: &Path,
    share_defs: Vec<ShareDef>,
    grants: Vec<GrantDef>,
    setup_clients: impl FnOnce(&mut KnownClients),
    bind_timeout: Option<Duration>,
) -> TestServer {
    start_server_with_config(
        dir,
        share_defs,
        grants,
        setup_clients,
        bind_timeout,
        SyncEngineConfig::default(),
    )
}

pub fn start_server_with_config(
    dir: &Path,
    share_defs: Vec<ShareDef>,
    grants: Vec<GrantDef>,
    setup_clients: impl FnOnce(&mut KnownClients),
    bind_timeout: Option<Duration>,
    engine_cfg: SyncEngineConfig,
) -> TestServer {
    let shares = ShareStore::from_config(
        &FrameworkConfig {
            shares: share_defs.clone(),
            grants,
            ..Default::default()
        },
        None,
    );
    let node_id = "test-srv".to_string();
    let mut map: ShareRegistry = HashMap::new();
    let mut engines = HashMap::new();
    for share in &share_defs {
        let exclusions = Arc::new(Exclusions::compile(&ExclusionConfig::default()));
        let engine = Arc::new(SyncEngine::new_configured(
            PathBuf::from(&share.path),
            node_id.clone(),
            exclusions,
            engine_cfg.clone(),
        ));
        engine.set_expected_share_id(share.id.clone());
        engines.insert(share.id.clone(), Arc::clone(&engine));
        map.insert(share.id.clone(), engine);
    }
    let registry = Arc::new(RwLock::new(map));
    let kc_path = dir.join("known_clients.toml");
    let mut kc = KnownClients::load_from_config(&kc_path);
    setup_clients(&mut kc);
    let known = Arc::new(Mutex::new(kc));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
    let tls_dir = dir.join("tls");
    std::fs::create_dir_all(&tls_dir).unwrap();
    let tls = build_server_tls_config(&tls_dir).unwrap();
    let server = Server::new(
        Arc::clone(&registry),
        Arc::clone(&shares),
        UserStore::empty(),
        node_id,
        addr.clone(),
        MessageBus::new(),
        Arc::clone(&known),
        tls,
    );
    let server = match bind_timeout {
        Some(d) => server.with_bind_timeout(d),
        None => server,
    };
    let server = Arc::new(server);
    let srv = server.clone();
    thread::spawn(move || {
        let _ = srv.run_with_listener(listener);
    });
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if TcpStream::connect(&addr).is_ok() {
            break;
        }
        assert!(Instant::now() < deadline, "server did not start");
        thread::sleep(Duration::from_millis(20));
    }
    thread::sleep(Duration::from_millis(200));
    TestServer {
        server,
        addr,
        shares,
        engines,
        dir: dir.to_path_buf(),
    }
}

pub fn make_identity(dir: &Path, name: &str) -> (PathBuf, String) {
    let id_dir = dir.join(name);
    std::fs::create_dir_all(&id_dir).unwrap();
    let _ = build_client_tls_config(&id_dir).unwrap();
    let der = std::fs::read(id_dir.join("client.der")).unwrap();
    let fp = cert_fingerprint(&der);
    (id_dir, fp)
}

pub fn allow_client(kc: &mut KnownClients, fp: &str, bound_user: Option<&str>) {
    kc.upsert_pending("node", fp, "127.0.0.1:4000");
    kc.set_status(fp, ClientStatus::Allowed);
    if let Some(u) = bound_user {
        kc.set_bound_user(fp, Some(u.to_string()));
    }
}

pub fn connect(addr: &str, identity_dir: &Path) -> Connection {
    let tls = build_client_tls_config(identity_dir).unwrap();
    let stream = TcpStream::connect(addr).unwrap();
    let _ = stream.set_nodelay(true);
    let server_name = rustls::pki_types::ServerName::try_from("filesync.local")
        .unwrap()
        .to_owned();
    Connection::new_client(stream, tls, server_name).unwrap()
}

pub fn recv(conn: &Connection) -> Message {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        match conn.recv_timeout(Duration::from_millis(100)) {
            Ok(m) => return m,
            Err(e)
                if e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::WouldBlock =>
            {
                assert!(Instant::now() < deadline, "timed out waiting for message");
            }
            Err(e) => panic!("recv failed: {e}"),
        }
    }
}

pub fn try_recv(conn: &Connection, wait: Duration) -> Option<Message> {
    let deadline = Instant::now() + wait;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return None;
        }
        match conn.recv_timeout(left.min(Duration::from_millis(100))) {
            Ok(m) => return Some(m),
            Err(e)
                if e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => return None,
        }
    }
}

pub fn hello_ok(conn: &Connection, node_id: &str) {
    conn.send(&Message::Hello {
        node_id: node_id.into(),
        protocol_version: PROTOCOL_VERSION,
        credential: None,
    })
    .unwrap();
    match recv(conn) {
        Message::Hello { .. } => {}
        other => panic!("expected Hello, got {other:?}"),
    }
}

pub fn bind(
    conn: &Connection,
    name: &str,
    id: Option<&str>,
) -> Result<(String, Vec<(String, Role)>), Message> {
    conn.send(&Message::ShareBind {
        share_name: name.into(),
        share_id: id.map(|s| s.to_string()),
    })
    .unwrap();
    match recv(conn) {
        Message::ShareBound { share_id, regions } => Ok((share_id, regions)),
        m @ Message::Rejected { .. } => Err(m),
        other => panic!("expected ShareBound/Rejected, got {other:?}"),
    }
}

/// After Hello/Hello + ShareBind/ShareBound, read server LedgerExchange and
/// reply with `client_entries`. Returns server entries.
pub fn exchange_ledger(conn: &Connection, client_entries: Vec<TombstoneDto>) -> Vec<TombstoneDto> {
    let entries = match recv(conn) {
        Message::LedgerExchange { entries } => entries,
        other => panic!("expected LedgerExchange, got {other:?}"),
    };
    conn.send(&Message::LedgerExchange {
        entries: client_entries,
    })
    .unwrap();
    entries
}

pub fn finish_to_live(conn: &Connection, client_node: &str) -> Vec<Message> {
    conn.send(&Message::ManifestExchange(Manifest {
        files: HashMap::new(),
        node_id: client_node.into(),
    }))
    .unwrap();
    let mut seen = Vec::new();
    loop {
        let m = recv(conn);
        seen.push(m.clone());
        match m {
            Message::SyncComplete => break,
            Message::ManifestExchange(_)
            | Message::Bundle(_)
            | Message::LargeFileStart { .. }
            | Message::LargeFileChunk { .. }
            | Message::LargeFileEnd { .. }
            | Message::Delete { .. }
            | Message::Rename { .. }
            | Message::PermissionDenied { .. }
            | Message::AccessChanged { .. }
            | Message::TripwireHold { .. }
            | Message::TripwireResolved { .. } => {}
            other => panic!("unexpected initial-sync frame: {other:?}"),
        }
    }
    conn.send(&Message::SyncComplete).unwrap();
    thread::sleep(Duration::from_millis(150));
    seen
}

pub fn tomb(path: &str, stamp: u64) -> TombstoneDto {
    TombstoneDto {
        path: PathBuf::from(path),
        deleted_at_ms: stamp,
        deleter_node: "n".into(),
        prev_hash: None,
        prev_mtime_ms: None,
        alive: false,
    }
}

pub fn file_meta(rel: &str, content: &[u8], mtime: u64) -> FileMetadata {
    FileMetadata {
        rel_path: PathBuf::from(rel),
        size: content.len() as u64,
        hash: *blake3::hash(content).as_bytes(),
        modified_ms: mtime,
        change_sequence: 0,
        is_dir: false,
    }
}

pub fn wait_until(what: &str, timeout: Duration, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    loop {
        if cond() {
            return;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(25));
    }
}
