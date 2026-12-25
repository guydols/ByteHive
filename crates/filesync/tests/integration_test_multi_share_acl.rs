#![cfg(target_os = "linux")]

//! Multi-share tests: multi-share isolation, prefix ACL visibility,
//! viewer inbound denial + acked journal drain, cross-boundary translation,
//! conn_id peer keying, handshake/ShareList/bind errors and timeout.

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
use bytehive_filesync::acl::{
    filter_message_for_peer, translate_delete_paths, translate_rename_for_peer, AccessView,
};
use bytehive_filesync::app::{build_client_tls_config, build_server_tls_config};
use bytehive_filesync::client::{Client, ClientShareStatus};
use bytehive_filesync::exclusions::{ExclusionConfig, Exclusions};
use bytehive_filesync::known_hosts::{ClientStatus, KnownClients};
use bytehive_filesync::protocol::*;
use bytehive_filesync::server::{Server, ShareRegistry};
use bytehive_filesync::sync_engine::SyncEngine;
use bytehive_filesync::transport::Connection;
use bytehive_filesync::{cert_fingerprint, timestamp_id};
use parking_lot::{Mutex, RwLock};

fn tmp_dir(label: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("bh_acl_{label}_{:x}", timestamp_id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn make_share_root(parent: &Path, dir_name: &str, id: &str, state: MarkerState) -> PathBuf {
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

fn share_def(id: &str, name: &str, root: &Path) -> ShareDef {
    ShareDef {
        id: id.into(),
        name: name.into(),
        path: root.to_string_lossy().into_owned(),
        owner: "admin".into(),
    }
}

fn grant(share_id: &str, principal: &str, role: &str, prefix: &str) -> GrantDef {
    GrantDef {
        share_id: share_id.into(),
        principal_type: "user".into(),
        principal: principal.into(),
        role: role.into(),
        prefix: prefix.into(),
    }
}

struct TestServer {
    server: Arc<Server>,
    addr: String,
    shares: Arc<ShareStore>,
    _dir: PathBuf,
    handle: Option<thread::JoinHandle<()>>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.server.shutdown();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn start_server(
    dir: &Path,
    share_defs: Vec<ShareDef>,
    grants: Vec<GrantDef>,
    setup_clients: impl FnOnce(&mut KnownClients),
    bind_timeout: Option<Duration>,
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
    for share in &share_defs {
        let exclusions = Arc::new(Exclusions::compile(&ExclusionConfig::default()));
        let engine = Arc::new(SyncEngine::new(
            PathBuf::from(&share.path),
            node_id.clone(),
            exclusions,
        ));
        engine.set_expected_share_id(share.id.clone());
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
    let handle = thread::spawn(move || {
        let _ = srv.run_with_listener(listener);
    });
    TestServer {
        server,
        addr,
        shares,
        _dir: dir.to_path_buf(),
        handle: Some(handle),
    }
}

fn make_identity(dir: &Path, name: &str) -> (PathBuf, String) {
    let id_dir = dir.join(name);
    std::fs::create_dir_all(&id_dir).unwrap();
    let _ = build_client_tls_config(&id_dir).unwrap();
    let der = std::fs::read(id_dir.join("client.der")).unwrap();
    let fp = cert_fingerprint(&der);
    (id_dir, fp)
}

fn allow_client(kc: &mut KnownClients, fp: &str, bound_user: Option<&str>) {
    kc.upsert_pending("node", fp, "127.0.0.1:4000");
    kc.set_status(fp, ClientStatus::Allowed);
    if let Some(u) = bound_user {
        kc.set_bound_user(fp, Some(u.to_string()));
    }
}

fn connect(addr: &str, identity_dir: &Path) -> Connection {
    let tls = build_client_tls_config(identity_dir).unwrap();
    let stream = TcpStream::connect(addr).unwrap();
    let _ = stream.set_nodelay(true);
    let server_name = rustls::pki_types::ServerName::try_from("filesync.local")
        .unwrap()
        .to_owned();
    Connection::new_client(stream, tls, server_name).unwrap()
}

fn recv(conn: &Connection) -> Message {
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

fn try_recv(conn: &Connection, wait: Duration) -> Option<Message> {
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

fn send_hello(conn: &Connection, node_id: &str) -> Message {
    conn.send(&Message::Hello {
        node_id: node_id.into(),
        protocol_version: PROTOCOL_VERSION,
        credential: None,
    })
    .unwrap();
    recv(conn)
}

fn hello_ok(conn: &Connection, node_id: &str) {
    match send_hello(conn, node_id) {
        Message::Hello { .. } => {}
        other => panic!("expected Hello, got {other:?}"),
    }
}

fn bind(conn: &Connection, name: &str, id: Option<&str>) -> Result<(String, Vec<(String, Role)>), Message> {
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

/// After Hello/Hello + ShareBind/ShareBound, read the server LedgerExchange
/// and reply with `client_entries`. Returns server entries.
fn exchange_ledger(conn: &Connection, client_entries: Vec<TombstoneDto>) -> Vec<TombstoneDto> {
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

/// Send an empty client ManifestExchange, drain server initial sync frames
/// until SyncComplete, then finish the client side with SyncComplete and wait
/// for the peer map insertion. Returns all frames seen.
fn finish_to_live(
    conn: &Connection,
    client_node: &str,
    server: &Server,
    share_id: &str,
    expected_peers: usize,
) -> Vec<Message> {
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
            | Message::AccessChanged { .. } => {}
            other => panic!("unexpected initial-sync frame: {other:?}"),
        }
    }
    conn.send(&Message::SyncComplete).unwrap();
    let deadline = Instant::now() + Duration::from_secs(4);
    while server.connected_peers(share_id) < expected_peers {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {expected_peers} live peer(s) on {share_id}"
        );
        thread::sleep(Duration::from_millis(10));
    }
    seen
}

fn tomb(path: &str, stamp: u64) -> TombstoneDto {
    TombstoneDto {
        path: PathBuf::from(path),
        deleted_at_ms: stamp,
        deleter_node: "n".into(),
        prev_hash: None,
        prev_mtime_ms: None,
        alive: false,
    }
}

fn file_meta(rel: &str, content: &[u8], mtime: u64) -> FileMetadata {
    FileMetadata {
        rel_path: PathBuf::from(rel),
        size: content.len() as u64,
        hash: *blake3::hash(content).as_bytes(),
        modified_ms: mtime,
        change_sequence: 0,
        is_dir: false,
    }
}

// ---------------------------------------------------------------------------
// 2-share isolation + B invisible to A-only (single share prefix ACL)
// ---------------------------------------------------------------------------

#[test]
fn two_share_isolation_and_share_list_visibility() {
    let dir = tmp_dir("isolation");
    let root_a = make_share_root(&dir, "root_a", "sa", MarkerState::Bound);
    let root_b = make_share_root(&dir, "root_b", "sb", MarkerState::Bound);
    std::fs::write(root_a.join("a.txt"), b"aaa").unwrap();
    std::fs::write(root_b.join("b.txt"), b"bbb").unwrap();

    let (id_alice, fp_alice) = make_identity(&dir, "id_alice");
    let shares = vec![
        share_def("sa", "Alpha", &root_a),
        share_def("sb", "Beta", &root_b),
    ];
    let grants = vec![
        grant("sa", "alice", "editor", ""),
        grant("sb", "bob", "editor", ""),
    ];
    let srv = start_server(
        &dir,
        shares,
        grants,
        |kc| allow_client(kc, &fp_alice, Some("alice")),
        None,
    );

    // ShareList shows only Alpha to alice; reuse-then-split binds on same conn.
    let conn = connect(&srv.addr, &id_alice);
    hello_ok(&conn, "alice-node");
    conn.send(&Message::ShareListRequest).unwrap();
    match recv(&conn) {
        Message::ShareList { shares } => {
            assert_eq!(shares.len(), 1);
            assert_eq!(shares[0].id, "sa");
            assert_eq!(shares[0].name, "Alpha");
            assert_eq!(shares[0].role, Role::Editor);
        }
        other => panic!("expected ShareList, got {other:?}"),
    }
    let (bound_id, regions) = bind(&conn, "Alpha", None).unwrap();
    assert_eq!(bound_id, "sa");
    assert_eq!(regions, vec![(String::new(), Role::Editor)]);
    let server_ledger = exchange_ledger(&conn, vec![]);
    // Share B's ledger/file must never leak into share A's session.
    assert!(server_ledger.iter().all(|e| e.path != Path::new("b.txt")));
    let seen = finish_to_live(&conn, "alice-node", &srv.server, &bound_id, 1);
    let mut server_manifest_paths = Vec::new();
    let mut bundle_paths = Vec::new();
    for m in &seen {
        match m {
            Message::ManifestExchange(mf) => {
                server_manifest_paths.extend(mf.files.keys().cloned())
            }
            Message::Bundle(b) => bundle_paths.extend(
                b.files
                    .iter()
                    .map(|f| f.metadata.rel_path.clone()),
            ),
            _ => {}
        }
    }
    assert!(server_manifest_paths.iter().any(|p| p == Path::new("a.txt")));
    assert!(!server_manifest_paths.iter().any(|p| p == Path::new("b.txt")));
    assert!(bundle_paths.iter().all(|p| p != Path::new("b.txt")));
    // Share A live file change reaches alice; share B file change does not.
    std::fs::write(root_a.join("live_a.txt"), b"live-a").unwrap();
    std::fs::write(root_b.join("live_b.txt"), b"live-b").unwrap();
    let mut saw_live_a = false;
    let mut saw_live_b = false;
    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline && !(saw_live_a && saw_live_b) {
        if let Some(m) = try_recv(&conn, Duration::from_millis(200)) {
            match m {
                Message::Bundle(b) => {
                    for f in b.files {
                        if f.metadata.rel_path == Path::new("live_a.txt") {
                            saw_live_a = true;
                        }
                        if f.metadata.rel_path == Path::new("live_b.txt") {
                            saw_live_b = true;
                        }
                    }
                }
                Message::LargeFileStart { metadata, .. } => {
                    if metadata.rel_path == Path::new("live_a.txt") {
                        saw_live_a = true;
                    }
                    if metadata.rel_path == Path::new("live_b.txt") {
                        saw_live_b = true;
                    }
                }
                _ => {}
            }
            if saw_live_a && !saw_live_b {
                // give a little extra time for a leaked B broadcast
                if let Some(m2) = try_recv(&conn, Duration::from_millis(250)) {
                    if let Message::Bundle(b) = m2 {
                        for f in b.files {
                            if f.metadata.rel_path == Path::new("live_b.txt") {
                                saw_live_b = true;
                            }
                        }
                    }
                }
                break;
            }
        }
    }
    assert!(saw_live_a, "share A change should reach A peer");
    assert!(!saw_live_b, "share B change must not reach A peer");

    // Alice cannot bind share B on a second connection (no access).
    let conn2 = connect(&srv.addr, &id_alice);
    hello_ok(&conn2, "alice-node-2");
    match bind(&conn2, "Beta", Some("sb")) {
        Err(Message::Rejected { code, .. }) => assert_eq!(code, RejectCode::Forbidden),
        other => panic!("expected Forbidden, got {other:?}"),
    }
    conn.shutdown();
}

#[test]
fn b_invisible_to_a_only_prefix_globally() {
    let dir = tmp_dir("b_invisible");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    std::fs::create_dir_all(root.join("A")).unwrap();
    std::fs::create_dir_all(root.join("B")).unwrap();
    std::fs::write(root.join("A/a.txt"), b"alpha").unwrap();
    std::fs::write(root.join("B/b.txt"), b"secret").unwrap();

    let (id_alice, fp_alice) = make_identity(&dir, "id_alice");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "A")],
        |kc| allow_client(kc, &fp_alice, Some("alice")),
        None,
    );
    // Seed server ledger tombstones in both A and B.
    let registry = srv.server.registry();
    let engine = registry.read().get("s1").cloned().unwrap();
    engine.scan().unwrap();
    engine.record_delete(PathBuf::from("A/gone.txt"), 1000, "n", None, None);
    engine.record_delete(PathBuf::from("B/gone.txt"), 1000, "n", None, None);

    let conn = connect(&srv.addr, &id_alice);
    hello_ok(&conn, "alice");
    let (_, regions) = bind(&conn, "Docs", None).unwrap();
    assert_eq!(regions, vec![("A".to_string(), Role::Editor)]);
    // Ledger outbound carries A only, never B.
    let server_ledger = exchange_ledger(
        &conn,
        vec![tomb("A/client-gone.txt", 2000), tomb("B/client-gone.txt", 2000)],
    );
    assert!(server_ledger.iter().any(|e| e.path == Path::new("A/gone.txt")));
    assert!(server_ledger.iter().all(|e| e.path != Path::new("B/gone.txt")));

    conn.send(&Message::ManifestExchange(Manifest {
        files: HashMap::new(),
        node_id: "alice".into(),
    }))
    .unwrap();
    let mut server_manifest: Option<Manifest> = None;
    let mut permission_denied_paths: Vec<PathBuf> = Vec::new();
    let mut bundles: Vec<FileBundle> = Vec::new();
    loop {
        let m = recv(&conn);
        match m {
            Message::ManifestExchange(mf) if server_manifest.is_none() => server_manifest = Some(mf),
            Message::PermissionDenied { paths, .. } => permission_denied_paths.extend(paths),
            Message::Bundle(b) => bundles.push(b),
            Message::SyncComplete => break,
            _ => {}
        }
    }
    // Inbound ledger merge dropped B and warned via PermissionDenied; A applied.
    assert!(
        permission_denied_paths.iter().any(|p| p == Path::new("B/client-gone.txt")),
        "denied ledger path reported: {permission_denied_paths:?}"
    );
    let snap = engine.ledger_snapshot();
    assert!(snap.get(Path::new("A/client-gone.txt")).is_some());
    assert!(snap.get(Path::new("B/client-gone.txt")).is_none());

    let mf = server_manifest.expect("server manifest");
    assert!(mf.files.contains_key(Path::new("A/a.txt")));
    assert!(mf.files.contains_key(Path::new("A")));
    assert!(!mf.files.contains_key(Path::new("B/b.txt")));
    assert!(!mf.files.contains_key(Path::new("B")));
    for b in &bundles {
        for f in &b.files {
            assert!(
                !f.metadata.rel_path.starts_with("B"),
                "B leaked in bundle: {:?}",
                f.metadata.rel_path
            );
        }
    }
    conn.send(&Message::SyncComplete).unwrap();

    // Inbound bundle/delete/rename touching B are denied but acked.
    let bundle = FileBundle {
        files: vec![FileData {
            metadata: file_meta("B/upload.txt", b"evil", 5000),
            content: b"evil".to_vec(),
            action_ms: Some(5000),

            base_hash: None,
        }],
        bundle_id: 1,
    };
    conn.send(&Message::Bundle(bundle)).unwrap();
    conn.send(&Message::Delete {
        paths: vec![PathBuf::from("B/b.txt")],
        deleted_at_ms: 5000,
        deleter: "alice".into(),
    })
    .unwrap();
    conn.send(&Message::Rename {
        from: PathBuf::from("A/a.txt"),
        to: PathBuf::from("B/moved.txt"),
        action_ms: 5000,
    })
    .unwrap();
    conn.send(&Message::ActionBatchEnd { upto_seq: 3 }).unwrap();
    let mut denied = Vec::new();
    let ack = loop {
        match recv(&conn) {
            Message::PermissionDenied { paths, .. } => denied.extend(paths),
            Message::ActionBatchAck { upto_seq } => break upto_seq,
            _ => {}
        }
    };
    assert_eq!(ack, 3, "denials still ack the batch");
    assert!(denied.iter().any(|p| p == Path::new("B/upload.txt")));
    assert!(denied.iter().any(|p| p == Path::new("B/b.txt")));
    assert!(denied.iter().any(|p| p == Path::new("B/moved.txt")));
    assert!(!root.join("B/upload.txt").exists());
    assert_eq!(std::fs::read(root.join("B/b.txt")).unwrap(), b"secret");
    assert_eq!(std::fs::read(root.join("A/a.txt")).unwrap(), b"alpha");
    assert!(!root.join("B/moved.txt").exists());

    // RequestChunks for B is refused; chunks for A are served.
    conn.send(&Message::RequestChunks {
        path: PathBuf::from("B/b.txt"),
        chunk_indices: vec![0],
    })
    .unwrap();
    conn.send(&Message::RequestChunks {
        path: PathBuf::from("A/a.txt"),
        chunk_indices: vec![0],
    })
    .unwrap();
    let mut got_a_chunk = false;
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline && !got_a_chunk {
        if let Some(m) = try_recv(&conn, Duration::from_millis(200)) {
            if let Message::LargeFileChunk { path, .. } = m {
                assert_eq!(path, PathBuf::from("A/a.txt"), "only visible chunk served");
                got_a_chunk = true;
            } else {
                assert!(
                    !matches!(&m, Message::LargeFileChunk { path, .. } if path == &PathBuf::from("B/b.txt"))
                );
            }
        }
    }
    assert!(got_a_chunk, "visible file chunk should be served");
    conn.shutdown();
}

// ---------------------------------------------------------------------------
// Viewer inbound: upload/delete/rename/ledger denied, acked, journal drains
// ---------------------------------------------------------------------------

#[test]
fn viewer_inbound_denied_acked_and_journal_drains() {
    let dir = tmp_dir("viewer");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    std::fs::write(root.join("existing.txt"), b"keep").unwrap();
    std::fs::write(root.join("move-from.txt"), b"move").unwrap();

    let (id_viewer, fp_viewer) = make_identity(&dir, "id_viewer");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "viewer", "viewer", "")],
        |kc| allow_client(kc, &fp_viewer, Some("viewer")),
        None,
    );
    let engine = srv.server.registry().read().get("s1").cloned().unwrap();
    engine.scan().unwrap();

    let conn = connect(&srv.addr, &id_viewer);
    hello_ok(&conn, "viewer");
    let (_, regions) = bind(&conn, "Docs", None).unwrap();
    assert_eq!(regions, vec![(String::new(), Role::Viewer)]);

    let server_ledger = exchange_ledger(&conn, vec![tomb("existing.txt", 9000)]);
    assert!(
        server_ledger
            .iter()
            .all(|e| e.path != Path::new("existing.txt")),
        "revoked viewer ledger entry must not leak: {server_ledger:?}"
    );

    // Journal drain chunk: upload + delete + rename + large-file start.
    let bundle = FileBundle {
        files: vec![FileData {
            metadata: file_meta("upload.txt", b"nope", 9000),
            content: b"nope".to_vec(),
            action_ms: Some(9000),

            base_hash: None,
        }],
        bundle_id: 7,
    };
    conn.send(&Message::Bundle(bundle)).unwrap();
    conn.send(&Message::Delete {
        paths: vec![PathBuf::from("existing.txt")],
        deleted_at_ms: 9000,
        deleter: "viewer".into(),
    })
    .unwrap();
    conn.send(&Message::Rename {
        from: PathBuf::from("move-from.txt"),
        to: PathBuf::from("moved.txt"),
        action_ms: 9000,
    })
    .unwrap();
    conn.send(&Message::LargeFileStart {
        metadata: file_meta("big.bin", b"0123456789", 9000),
        total_chunks: 1,
        action_ms: Some(9000),

        base_hash: None,
    })
    .unwrap();
    conn.send(&Message::ActionBatchEnd { upto_seq: 4 }).unwrap();

    let mut denied = Vec::new();
    let mut saw_ledger_denied = false;
    let ack = loop {
        match recv(&conn) {
            Message::PermissionDenied { reason, paths } => {
                if reason.contains("ledger") {
                    saw_ledger_denied = true;
                }
                denied.extend(paths);
            }
            Message::ActionBatchAck { upto_seq } => break upto_seq,
            other => panic!("unexpected frame while draining denied actions: {other:?}"),
        }
    };
    assert_eq!(ack, 4, "all denied journal actions must still be acked");
    assert!(saw_ledger_denied, "viewer ledger entry must be denied");
    for p in [
        "upload.txt",
        "existing.txt",
        "move-from.txt",
        "moved.txt",
        "big.bin",
    ] {
        assert!(
            denied.iter().any(|x| x == Path::new(p)),
            "expected PermissionDenied for {p}, got {denied:?}"
        );
    }
    assert!(!root.join("upload.txt").exists());
    assert_eq!(std::fs::read(root.join("existing.txt")).unwrap(), b"keep");
    assert_eq!(std::fs::read(root.join("move-from.txt")).unwrap(), b"move");
    assert!(!root.join("moved.txt").exists());
    assert!(!root.join("big.bin").exists());
    assert!(!root
        .join(".bh_filesync/transfers")
        .read_dir()
        .map(|mut d| d.next().is_some())
        .unwrap_or(false));
    assert!(engine.ledger_snapshot().get(Path::new("existing.txt")).is_none());

    // Finish handshake (read-only sync from server) and stop.
    conn.send(&Message::ManifestExchange(Manifest {
        files: HashMap::new(),
        node_id: "viewer".into(),
    }))
    .unwrap();
    loop {
        match recv(&conn) {
            Message::SyncComplete => break,
            _ => {}
        }
    }
    conn.send(&Message::SyncComplete).unwrap();
    conn.shutdown();
}

// ---------------------------------------------------------------------------
// LargeFile abort cleans transfers/ when permission is revoked mid-transfer
// ---------------------------------------------------------------------------

#[test]
fn large_file_abort_cleans_transfers() {
    let dir = tmp_dir("large_abort");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    std::fs::create_dir_all(root.join("edit")).unwrap();
    std::fs::write(root.join("edit/keep.txt"), b"keep").unwrap();
    let (id_alice, fp_alice) = make_identity(&dir, "id_alice");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "edit")],
        |kc| allow_client(kc, &fp_alice, Some("alice")),
        None,
    );
    let engine = srv.server.registry().read().get("s1").cloned().unwrap();
    engine.scan().unwrap();

    let conn = connect(&srv.addr, &id_alice);
    hello_ok(&conn, "alice");
    bind(&conn, "Docs", None).unwrap();
    exchange_ledger(&conn, vec![]);
    finish_to_live(&conn, "alice", &srv.server, "s1", 1);

    let content = b"0123456789";
    conn.send(&Message::LargeFileStart {
        metadata: file_meta("edit/big.bin", content, 5000),
        total_chunks: 1,
        action_ms: Some(5000),

        base_hash: None,
    })
    .unwrap();
    conn.send(&Message::ActionBatchEnd { upto_seq: 1 }).unwrap();
    // Wait for ack (start admitted, tmp file created).
    loop {
        match recv(&conn) {
            Message::ActionBatchAck { .. } => break,
            Message::PermissionDenied { .. } => panic!("editor start must be allowed"),
            _ => {}
        }
    }
    let transfers = root.join(".bh_filesync/transfers");
    assert!(
        transfers.read_dir().map(|mut d| d.next().is_some()).unwrap_or(false),
        "large-file start should stage a tmp file"
    );

    // Revoke the editor grant; the live connection's next chunk is denied and
    // the in-progress transfer must be aborted/cleaned.
    srv.shares
        .remove_grant("s1", "user", "alice", "edit")
        .unwrap();
    conn.send(&Message::LargeFileChunk {
        path: PathBuf::from("edit/big.bin"),
        chunk_index: 0,
        data: content.to_vec(),
    })
    .unwrap();
    conn.send(&Message::ActionBatchEnd { upto_seq: 2 }).unwrap();
    let mut saw_denied = false;
    loop {
        match recv(&conn) {
            Message::PermissionDenied { .. } => saw_denied = true,
            Message::ActionBatchAck { upto_seq } => {
                assert_eq!(upto_seq, 2);
                break;
            }
            _ => {}
        }
    }
    assert!(saw_denied, "chunk after revocation must be denied");
    assert!(
        !transfers.read_dir().map(|mut d| d.next().is_some()).unwrap_or(false),
        "aborted transfer tmp must be removed"
    );
    assert!(!root.join("edit/big.bin").exists());
    conn.shutdown();
}

// ---------------------------------------------------------------------------
// Cross-boundary translation (Delete ancestor -> per-prefix, Rename rules)
// ---------------------------------------------------------------------------

#[test]
fn cross_boundary_delete_and_rename_translation() {
    let dir = tmp_dir("translate");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    std::fs::create_dir_all(root.join("A")).unwrap();
    std::fs::create_dir_all(root.join("B")).unwrap();
    std::fs::create_dir_all(root.join("top/sub")).unwrap();
    std::fs::write(root.join("A/f.txt"), b"a").unwrap();
    std::fs::write(root.join("A/imported.txt"), b"imported").unwrap();
    std::fs::write(root.join("B/g.txt"), b"b").unwrap();
    std::fs::write(root.join("top/sub/t.txt"), b"t").unwrap();

    let store = ShareStore::from_config(
        &FrameworkConfig {
            shares: vec![share_def("s1", "Docs", &root)],
            grants: vec![
                grant("s1", "alice", "editor", "A"),
                grant("s1", "alice", "editor", "top/sub"),
            ],
            ..Default::default()
        },
        None,
    );
    let ex = Arc::new(Exclusions::compile(&ExclusionConfig::default()));
    let engine = Arc::new(SyncEngine::new(root.clone(), "srv".into(), ex));
    engine.scan().unwrap();
    let auth = bytehive_core::users::AuthContext {
        username: "alice".into(),
        display_name: "alice".into(),
        groups: vec!["user".into()],
        method: bytehive_core::users::AuthMethod::DevMode,
    };
    let view = AccessView::new(store, auth, "s1");

    // Delete ancestor -> per-prefix expansion; direct visible stays; unrelated
    // is dropped.
    assert_eq!(
        translate_delete_paths(&view, &[PathBuf::from("top")]),
        vec![PathBuf::from("top/sub")]
    );
    assert_eq!(
        translate_delete_paths(&view, &[PathBuf::from("A/f.txt")]),
        vec![PathBuf::from("A/f.txt")]
    );
    assert!(translate_delete_paths(&view, &[PathBuf::from("B")]).is_empty());

    // Rename both visible -> Rename.
    let out = translate_rename_for_peer(
        &engine,
        &view,
        &PathBuf::from("A/f.txt"),
        &PathBuf::from("A/renamed.txt"),
        42,
    );
    assert!(matches!(out.as_slice(), [Message::Rename { from, to, action_ms: 42 }]
        if from == Path::new("A/f.txt") && to == Path::new("A/renamed.txt")));

    // Rename only-from visible -> Delete.
    let out = filter_message_for_peer(
        &engine,
        &view,
        &Message::Rename {
            from: PathBuf::from("A/f.txt"),
            to: PathBuf::from("B/stolen.txt"),
            action_ms: 43,
        },
    );
    assert!(matches!(out.as_slice(), [Message::Delete { paths, .. }]
        if paths == &vec![PathBuf::from("A/f.txt")]));

    // Rename only-to visible -> Bundle of the new path.
    let out = filter_message_for_peer(
        &engine,
        &view,
        &Message::Rename {
            from: PathBuf::from("B/g.txt"),
            to: PathBuf::from("A/imported.txt"),
            action_ms: 44,
        },
    );
    assert!(matches!(out.as_slice(), [Message::Bundle(b)]
        if b.files.iter().any(|f| f.metadata.rel_path == Path::new("A/imported.txt"))));

    // Outbound bundle/manifest/ledger filtering.
    let manifest = engine.get_manifest();
    let filtered = bytehive_filesync::acl::filter_manifest_outbound(&view, &manifest);
    assert!(filtered.files.keys().all(|p| !p.starts_with("B")));
    let bundle = FileBundle {
        files: vec![
            FileData {
                metadata: file_meta("A/ok.txt", b"ok", 1),
                content: b"ok".to_vec(),
                action_ms: None,

                base_hash: None,
            },
            FileData {
                metadata: file_meta("B/no.txt", b"no", 1),
                content: b"no".to_vec(),
                action_ms: None,

                base_hash: None,
            },
        ],
        bundle_id: 9,
    };
    let out = filter_message_for_peer(&engine, &view, &Message::Bundle(bundle));
    match out.as_slice() {
        [Message::Bundle(b)] => {
            assert_eq!(b.files.len(), 1);
            assert_eq!(b.files[0].metadata.rel_path, Path::new("A/ok.txt"));
        }
        other => panic!("expected filtered bundle, got {other:?}"),
    }
    let ledger = filter_message_for_peer(
        &engine,
        &view,
        &Message::LedgerExchange {
            entries: vec![tomb("A/gone", 1), tomb("B/gone", 1)],
        },
    );
    assert!(matches!(ledger.as_slice(), [Message::LedgerExchange { entries }]
        if entries.len() == 1 && entries[0].path == Path::new("A/gone")));
}

// ---------------------------------------------------------------------------
// Spoofed node_id cannot evict another peer
// ---------------------------------------------------------------------------

#[test]
fn spoofed_node_id_cannot_evict_peer() {
    let dir = tmp_dir("spoof");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    let (id1, fp1) = make_identity(&dir, "id1");
    let (id2, fp2) = make_identity(&dir, "id2");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "admin", "editor", "")],
        |kc| {
            kc.upsert_pending("dup-node", &fp1, "127.0.0.1:4001");
            kc.set_status(&fp1, ClientStatus::Allowed);
            kc.set_bound_user(&fp1, Some("admin".into()));
            kc.upsert_pending("dup-node", &fp2, "127.0.0.1:4002");
            kc.set_status(&fp2, ClientStatus::Allowed);
            kc.set_bound_user(&fp2, Some("admin".into()));
        },
        None,
    );

    let c1 = connect(&srv.addr, &id1);
    hello_ok(&c1, "same-node-id");
    bind(&c1, "Docs", None).unwrap();
    exchange_ledger(&c1, vec![]);
    finish_to_live(&c1, "same-node-id", &srv.server, "s1", 1);

    // Second connection spoofs the exact same node_id; it must not replace
    // the first peer in the conn_id-keyed map.
    let c2 = connect(&srv.addr, &id2);
    hello_ok(&c2, "same-node-id");
    bind(&c2, "Docs", None).unwrap();
    exchange_ledger(&c2, vec![]);
    finish_to_live(&c2, "same-node-id", &srv.server, "s1", 2);

    std::fs::write(root.join("broadcast.txt"), b"hello both").unwrap();
    let mut got1 = false;
    let mut got2 = false;
    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline && !(got1 && got2) {
        if !got1 {
            if let Some(m) = try_recv(&c1, Duration::from_millis(100)) {
                if let Message::Bundle(b) = m {
                    if b.files
                        .iter()
                        .any(|f| f.metadata.rel_path == Path::new("broadcast.txt"))
                    {
                        got1 = true;
                    }
                }
            }
        }
        if !got2 {
            if let Some(m) = try_recv(&c2, Duration::from_millis(100)) {
                if let Message::Bundle(b) = m {
                    if b.files
                        .iter()
                        .any(|f| f.metadata.rel_path == Path::new("broadcast.txt"))
                    {
                        got2 = true;
                    }
                }
            }
        }
    }
    assert!(got1, "first same-node-id peer must still receive broadcasts");
    assert!(got2, "second peer must receive broadcasts");
    c1.shutdown();
    c2.shutdown();
}

// ---------------------------------------------------------------------------
// Handshake: version mismatch, ShareList, bind errors, second bind, timeout
// ---------------------------------------------------------------------------

#[test]
fn version_mismatch_closes_with_rejected() {
    let dir = tmp_dir("version");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    let (id, _fp) = make_identity(&dir, "id");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![],
        |_kc| {},
        None,
    );
    let conn = connect(&srv.addr, &id);
    conn.send(&Message::Hello {
        node_id: "old-client".into(),
        protocol_version: 10,
        credential: None,
    })
    .unwrap();
    match recv(&conn) {
        Message::Rejected { code, reason } => {
            assert_eq!(code, RejectCode::VersionMismatch);
            let server_v = PROTOCOL_VERSION.to_string();
            assert!(
                reason.contains(&server_v) && reason.contains("10"),
                "reason: {reason}"
            );
        }
        other => panic!("expected Rejected VersionMismatch, got {other:?}"),
    }
    // Server closes the connection after rejection.
    let closed = loop {
        match conn.recv_timeout(Duration::from_secs(3)) {
            Ok(_) => continue,
            Err(e) => break e.kind(),
        }
    };
    assert!(
        matches!(
            closed,
            std::io::ErrorKind::ConnectionAborted
                | std::io::ErrorKind::UnexpectedEof
                | std::io::ErrorKind::BrokenPipe
                | std::io::ErrorKind::ConnectionReset
        ),
        "expected connection close, got {closed:?}"
    );
}

#[test]
fn share_list_after_hello_unbound_and_revoked_then_bind() {
    let dir = tmp_dir("sharelist");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    let (id_unbound, fp_unbound) = make_identity(&dir, "id_unbound");
    let (id_revoked, fp_revoked) = make_identity(&dir, "id_revoked");
    let (id_alice, fp_alice) = make_identity(&dir, "id_alice");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "viewer", "")],
        move |kc| {
            allow_client(kc, &fp_unbound, None);
            allow_client(kc, &fp_revoked, Some("bob")); // no grants -> revoked/zero-share
            allow_client(kc, &fp_alice, Some("alice"));
        },
        None,
    );

    for (id_dir, node) in [(&id_unbound, "unbound"), (&id_revoked, "revoked")] {
        let conn = connect(&srv.addr, id_dir);
        hello_ok(&conn, node);
        conn.send(&Message::ShareListRequest).unwrap();
        match recv(&conn) {
            Message::ShareList { shares } => {
                assert!(shares.is_empty(), "expected empty ShareList, got {shares:?}");
            }
            other => panic!("expected ShareList, got {other:?}"),
        }
        // Binding without an accessible user is Forbidden.
        match bind(&conn, "Docs", None) {
            Err(Message::Rejected { code, .. }) => assert_eq!(code, RejectCode::Forbidden),
            other => panic!("expected Forbidden, got {other:?}"),
        }
        conn.shutdown();
    }

    let conn = connect(&srv.addr, &id_alice);
    hello_ok(&conn, "alice");
    conn.send(&Message::ShareListRequest).unwrap();
    match recv(&conn) {
        Message::ShareList { shares } => {
            assert_eq!(shares.len(), 1);
            assert_eq!(shares[0].id, "s1");
            assert_eq!(shares[0].name, "Docs");
            assert_eq!(shares[0].role, Role::Viewer);
        }
        other => panic!("expected ShareList, got {other:?}"),
    }
    // Same connection may continue to ShareBind (reuse-then-split).
    let (sid, regions) = bind(&conn, "Docs", None).unwrap();
    assert_eq!(sid, "s1");
    assert_eq!(regions, vec![(String::new(), Role::Viewer)]);
    conn.shutdown();
}

#[test]
fn bind_unknown_and_offline_rejected() {
    let dir = tmp_dir("binderr");
    let root_a = make_share_root(&dir, "root_a", "sa", MarkerState::Bound);
    let root_off = make_share_root(&dir, "root_off", "soff", MarkerState::Binding);
    let (id_admin, fp_admin) = make_identity(&dir, "id_admin");
    let srv = start_server(
        &dir,
        vec![
            share_def("sa", "Alpha", &root_a),
            share_def("soff", "Offline", &root_off),
        ],
        vec![],
        move |kc| allow_client(kc, &fp_admin, Some("admin")),
        None,
    );

    // Unknown share name/id.
    let conn = connect(&srv.addr, &id_admin);
    hello_ok(&conn, "admin");
    match bind(&conn, "Nope", None) {
        Err(Message::Rejected { code, reason }) => {
            assert_eq!(code, RejectCode::Unknown, "reason: {reason}");
        }
        other => panic!("expected Unknown, got {other:?}"),
    }
    conn.shutdown();

    let conn = connect(&srv.addr, &id_admin);
    hello_ok(&conn, "admin");
    match bind(&conn, "", Some("does-not-exist")) {
        Err(Message::Rejected { code, .. }) => assert_eq!(code, RejectCode::Unknown),
        other => panic!("expected Unknown, got {other:?}"),
    }
    conn.shutdown();

    // Marker in `binding` state -> Offline.
    let conn = connect(&srv.addr, &id_admin);
    hello_ok(&conn, "admin");
    match bind(&conn, "Offline", None) {
        Err(Message::Rejected { code, reason }) => {
            assert_eq!(code, RejectCode::Offline, "reason: {reason}");
        }
        other => panic!("expected Offline, got {other:?}"),
    }
    conn.shutdown();
}

#[test]
fn second_share_bind_is_rejected() {
    let dir = tmp_dir("secondbind");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    let (id_admin, fp_admin) = make_identity(&dir, "id_admin");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![],
        move |kc| allow_client(kc, &fp_admin, Some("admin")),
        None,
    );
    let conn = connect(&srv.addr, &id_admin);
    hello_ok(&conn, "admin");
    bind(&conn, "Docs", None).unwrap();
    // Server now sends LedgerExchange; send a second ShareBind instead of the
    // ledger reply.
    conn.send(&Message::ShareBind {
        share_name: "Docs".into(),
        share_id: Some("s1".into()),
    })
    .unwrap();
    let mut rejected = false;
    for _ in 0..3 {
        match recv(&conn) {
            Message::Rejected { code, reason } => {
                assert_eq!(code, RejectCode::Other);
                assert!(reason.contains("already bound"), "reason: {reason}");
                rejected = true;
                break;
            }
            Message::LedgerExchange { .. } => continue,
            _ => continue,
        }
    }
    assert!(rejected, "second ShareBind must be rejected");
    conn.shutdown();
}

#[test]
fn pre_bind_timeout_rejects() {
    let dir = tmp_dir("timeout");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    let (id, fp) = make_identity(&dir, "id");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![],
        move |kc| allow_client(kc, &fp, Some("admin")),
        Some(Duration::from_millis(250)),
    );
    let conn = connect(&srv.addr, &id);
    hello_ok(&conn, "slow");
    match recv(&conn) {
        Message::Rejected { code, reason } => {
            assert_eq!(code, RejectCode::Other);
            assert!(reason.contains("timed out") || reason.contains("ShareBind"));
        }
        other => panic!("expected timeout Rejected, got {other:?}"),
    }
    conn.shutdown();
}

// ---------------------------------------------------------------------------
// Client library journal drain for a viewer is acked and empties the journal
// ---------------------------------------------------------------------------

#[test]
fn viewer_client_offline_delete_journal_drains_and_is_denied() {
    let dir = tmp_dir("viewer_client");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    std::fs::write(root.join("server-file.txt"), b"keep me").unwrap();
    let (id_dir, fp) = make_identity(&dir, "id");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "viewer", "viewer", "")],
        move |kc| allow_client(kc, &fp, Some("viewer")),
        None,
    );

    let cli_root = dir.join("cli");
    std::fs::create_dir_all(&cli_root).unwrap();
    write_marker(
        &cli_root,
        &ShareMarker {
            share_id: "s1".into(),
            state: MarkerState::Bound,
        },
    )
    .unwrap();
    let ex = Arc::new(Exclusions::compile(&ExclusionConfig::default()));
    let cli_engine = Arc::new(SyncEngine::new(
        cli_root.clone(),
        format!("cli-{:x}", timestamp_id()),
        ex,
    ));
    // Journal an offline delete for a path the client saw earlier (viewer).
    let deleted_at = bytehive_filesync::ledger::now_ms();
    cli_engine
        .journal()
        .delete(PathBuf::from("server-file.txt"), deleted_at)
        .unwrap();
    assert!(!cli_engine.journal().is_empty());

    let client = Arc::new(Client::new_standalone(
        cli_engine.clone(),
        srv.addr.clone(),
        id_dir.clone(),
        None,
    ));
    let cli = client.clone();
    let session = thread::spawn(move || cli.session());
    let deadline = Instant::now() + Duration::from_secs(12);
    while !cli_engine.journal().is_empty() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(50));
    }
    assert!(
        cli_engine.journal().is_empty(),
        "viewer journal must drain (denied actions are acked)"
    );
    assert_eq!(
        std::fs::read(root.join("server-file.txt")).unwrap(),
        b"keep me",
        "viewer delete must be denied on the server"
    );
    // Wait for the read-only session to finish initial sync before shutting
    // down, so the session result is deterministic rather than racing a phase
    // boundary.
    let deadline = Instant::now() + Duration::from_secs(12);
    while client.status().status == ClientShareStatus::Connecting && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(50));
    }
    assert_ne!(
        client.status().status,
        ClientShareStatus::Connecting,
        "viewer session should reach the live phase"
    );
    client.shutdown();
    srv.server.shutdown();
    let session_result = session.join().expect("viewer session thread must not panic");
    if let Err(e) = session_result {
        assert!(
            matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::NotConnected
            ),
            "viewer session should end with a connection-termination error after server shutdown: {e:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// AccessChanged / AccessRevoked recompute on grant events
// ---------------------------------------------------------------------------

#[test]
fn recompute_access_sends_changed_then_revoked() {
    let dir = tmp_dir("recompute");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    let (id_alice, fp_alice) = make_identity(&dir, "id_alice");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "viewer", "")],
        |kc| allow_client(kc, &fp_alice, Some("alice")),
        None,
    );
    let conn = connect(&srv.addr, &id_alice);
    hello_ok(&conn, "alice");
    bind(&conn, "Docs", None).unwrap();
    exchange_ledger(&conn, vec![]);
    finish_to_live(&conn, "alice", &srv.server, "s1", 1);

    srv.shares
        .add_grant("s1", "user", "alice", Role::Editor, "extra")
        .unwrap();
    srv.server.recompute_access("s1");
    match recv(&conn) {
        Message::AccessChanged { regions } => {
            assert!(
                regions.contains(&("extra".to_string(), Role::Editor)),
                "regions: {regions:?}"
            );
            assert!(regions.contains(&(String::new(), Role::Viewer)));
        }
        other => panic!("expected AccessChanged, got {other:?}"),
    }

    srv.shares
        .remove_grant("s1", "user", "alice", "extra")
        .unwrap();
    srv.shares
        .remove_grant("s1", "user", "alice", "")
        .unwrap();
    srv.server.recompute_access("s1");
    match recv(&conn) {
        Message::AccessRevoked { .. } => {}
        other => panic!("expected AccessRevoked, got {other:?}"),
    }
    // Connection is closed after revocation.
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match conn.recv_timeout(Duration::from_millis(100)) {
            Ok(Message::Ping) | Ok(Message::Pong) => continue,
            Ok(other) => panic!("unexpected frame after revoke: {other:?}"),
            Err(e)
                if e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::WouldBlock =>
            {
                assert!(Instant::now() < deadline, "connection not closed after revoke");
            }
            Err(_) => break,
        }
    }
}

#[test]
fn partial_dir_rename_translates_per_visible_entries() {
    let dir = tmp_dir("partial_dir");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    std::fs::create_dir_all(root.join("dir/public")).unwrap();
    std::fs::create_dir_all(root.join("dir/secret")).unwrap();
    std::fs::write(root.join("dir/public/ok.txt"), b"ok").unwrap();
    std::fs::write(root.join("dir/secret/hidden.txt"), b"hidden").unwrap();

    let store = ShareStore::from_config(
        &FrameworkConfig {
            shares: vec![share_def("s1", "Docs", &root)],
            grants: vec![grant("s1", "alice", "editor", "dir/public")],
            ..Default::default()
        },
        None,
    );
    let ex = Arc::new(Exclusions::compile(&ExclusionConfig::default()));
    let engine = Arc::new(SyncEngine::new(root.clone(), "srv".into(), ex));
    engine.scan().unwrap();
    // Simulate a local directory rename on disk (manifest still lists old
    // paths, like the live watcher broadcast path).
    std::fs::rename(root.join("dir"), root.join("newdir")).unwrap();
    let auth = bytehive_core::users::AuthContext {
        username: "alice".into(),
        display_name: "alice".into(),
        groups: vec!["user".into()],
        method: bytehive_core::users::AuthMethod::DevMode,
    };
    let view = AccessView::new(store, auth, "s1");
    let out = translate_rename_for_peer(
        &engine,
        &view,
        &PathBuf::from("dir"),
        &PathBuf::from("newdir"),
        99,
    );
    match out.as_slice() {
        [Message::Delete { paths, .. }] => {
            assert_eq!(paths, &vec![PathBuf::from("dir/public")]);
        }
        other => panic!("expected per-visible Delete of dir/public, got {other:?}"),
    }
}

#[test]
fn partial_dir_rename_with_root_grant_skips_denied_subtree() {
    let dir = tmp_dir("partial_root");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    std::fs::create_dir_all(root.join("dir/public")).unwrap();
    std::fs::create_dir_all(root.join("dir/secret")).unwrap();
    std::fs::write(root.join("dir/public/ok.txt"), b"ok").unwrap();
    std::fs::write(root.join("dir/secret/hidden.txt"), b"hidden").unwrap();

    let store = ShareStore::from_config(
        &FrameworkConfig {
            shares: vec![share_def("s1", "Docs", &root)],
            grants: vec![
                grant("s1", "alice", "editor", ""),
                grant("s1", "alice", "none", "dir/secret"),
            ],
            ..Default::default()
        },
        None,
    );
    let ex = Arc::new(Exclusions::compile(&ExclusionConfig::default()));
    let engine = Arc::new(SyncEngine::new(root.clone(), "srv".into(), ex));
    engine.scan().unwrap();
    std::fs::rename(root.join("dir"), root.join("newdir")).unwrap();
    let auth = bytehive_core::users::AuthContext {
        username: "alice".into(),
        display_name: "alice".into(),
        groups: vec!["user".into()],
        method: bytehive_core::users::AuthMethod::DevMode,
    };
    let view = AccessView::new(store, auth, "s1");
    let out = translate_rename_for_peer(
        &engine,
        &view,
        &PathBuf::from("dir"),
        &PathBuf::from("newdir"),
        7,
    );
    // Never a root Rename for a partial directory.
    assert!(
        !out.iter().any(|m| matches!(m, Message::Rename { from, .. } if from == Path::new("dir"))),
        "root partial dir rename must not be forwarded: {out:?}"
    );
    // The visible public child is renamed per-visible; the old denied child
    // is not deleted as a whole directory (its new path is now visible).
    assert!(out.iter().any(|m| matches!(
        m,
        Message::Rename { from, to, .. }
            if from == Path::new("dir/public") && to == Path::new("newdir/public")
    )), "out: {out:?}");
}
