use super::*;
use crate::exclusions::{ExclusionConfig, Exclusions};
use crate::gui::state::new_shared_state;
use crate::ledger::TombstoneOrigin;
use crate::protocol::{FileBundle, FileData, FileMetadata, Message};
use crate::sync_engine::{ScanTripwireReport, SyncEngine};
use bytehive_core::MessageBus;
use std::net::{TcpListener, TcpStream};
use std::sync::OnceLock;

fn tls() -> Arc<rustls::ClientConfig> {
    static TLS: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    TLS.get_or_init(crate::app::build_ephemeral_client_tls_config)
        .clone()
}

fn test_client(root: &Path, node: &str) -> (Client, Arc<SyncEngine>) {
    let ex = Arc::new(Exclusions::compile(&ExclusionConfig::default()));
    let engine = Arc::new(SyncEngine::new(root.to_path_buf(), node.to_string(), ex));
    let client = Client {
        engine: engine.clone(),
        server_addr: "127.0.0.1:1".to_string(),
        bus: None,
        stopped: Arc::new(AtomicBool::new(false)),
        identity_dir: root.to_path_buf(),
        tls_config: tls(),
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
    };
    (client, engine)
}

fn file_meta(rel: &str, content: &[u8], modified_ms: u64) -> FileMetadata {
    FileMetadata {
        rel_path: PathBuf::from(rel),
        size: content.len() as u64,
        hash: *blake3::hash(content).as_bytes(),
        modified_ms,
        change_sequence: 0,
        is_dir: false,
    }
}

fn bundle(rel: &str, content: &[u8], modified_ms: u64) -> FileBundle {
    FileBundle {
        files: vec![FileData {
            metadata: file_meta(rel, content, modified_ms),
            content: content.to_vec(),
            action_ms: None,

            base_hash: None,
        }],
        bundle_id: 1,
    }
}

fn loopback_pair() -> (Arc<Connection>, Arc<Connection>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let server_tls = crate::app::build_server_tls_config(dir.path()).unwrap();
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let _ = stream.set_nodelay(true);
        Connection::new_server(stream, server_tls).unwrap()
    });
    let stream = TcpStream::connect(addr).unwrap();
    let _ = stream.set_nodelay(true);
    let client_tls = crate::app::build_client_tls_config(&dir.path().join("client")).unwrap();
    let server_name = rustls::pki_types::ServerName::try_from("filesync.local")
        .unwrap()
        .to_owned();
    let client = Connection::new_client(stream, client_tls, server_name).unwrap();
    let server = server.join().unwrap();
    (Arc::new(client), Arc::new(server))
}

fn recv_msg(conn: &Connection) -> Message {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match conn.recv_timeout(Duration::from_millis(50)) {
            Ok(m) => return m,
            Err(e)
                if e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::WouldBlock =>
            {
                assert!(Instant::now() < deadline, "timed out waiting for message");
            }
            Err(e) => panic!("recv failed: {e}"),
        }
    }
}

fn wait_closed(conn: &Connection) {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match conn.recv_timeout(Duration::from_millis(25)) {
            Ok(_) => {}
            Err(e)
                if e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::WouldBlock =>
            {
                assert!(Instant::now() < deadline, "peer did not observe shutdown");
            }
            Err(_) => return,
        }
    }
}

#[test]
fn handle_permission_denied_clears_metadata_status_and_notifies() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (mut client, engine) = test_client(root, "cli");
    let bus = MessageBus::new();
    let rx = bus.subscribe("*", 32);
    let gs = new_shared_state();
    client.bus = Some(bus);
    client.gui_state = Some(gs.clone());

    // Empty path list is a no-op.
    client.handle_permission_denied("nothing", &[]);
    assert!(client.status().permission_denied.is_empty());
    assert!(rx.try_recv().is_err());

    let paths = vec![PathBuf::from("b.txt"), PathBuf::from("a.txt")];
    engine.journal().upsert(PathBuf::from("a.txt"), 5, None).unwrap();
    engine.record_delete(PathBuf::from("a.txt"), 5, "cli", None, None);
    client.handle_permission_denied("denied-a", &paths);
    client.handle_permission_denied("denied-a2", &paths);
    let st = client.status();
    assert_eq!(
        st.permission_denied,
        vec![PathBuf::from("a.txt"), PathBuf::from("b.txt")]
    );
    assert!(engine.journal().is_empty());
    assert!(engine.ledger_snapshot().is_empty());
    assert!(gs
        .read()
        .log
        .entries()
        .iter()
        .any(|e| e.contains("Permission denied for 2 path(s): denied-a")));

    let mut topics = Vec::new();
    let mut reasons = Vec::new();
    while let Ok(msg) = rx.try_recv() {
        topics.push(msg.topic.clone());
        if msg.topic == "filesync.permission_denied" {
            reasons.push(msg.payload["reason"].as_str().unwrap().to_string());
            assert_eq!(msg.payload["paths"].as_array().unwrap().len(), 2);
        }
    }
    assert_eq!(
        topics
            .iter()
            .filter(|t| *t == "filesync.permission_denied")
            .count(),
        2
    );
    assert_eq!(reasons, vec!["denied-a", "denied-a2"]);
}

#[test]
fn record_client_rescan_hold_threshold_entries_and_replace() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (client, engine) = test_client(root, "cli");

    let mut deleted: Vec<PathBuf> = (0..19).map(|i| PathBuf::from(format!("f{i:02}"))).collect();
    let report = ScanTripwireReport {
        pre_manifest_entries: 100,
        deleted_paths: deleted.clone(),
        removed_entries: vec![],
    };
    assert!(client.record_client_rescan_hold("s1", &report).is_none());

    deleted.push(PathBuf::from("f19"));
    let meta = file_meta("f00", b"abc", 1234);
    let report = ScanTripwireReport {
        pre_manifest_entries: 100,
        deleted_paths: deleted.clone(),
        removed_entries: vec![(PathBuf::from("f00"), meta.clone())],
    };
    let hold = client.record_client_rescan_hold("s1", &report).unwrap();
    assert_eq!(hold.count, 20);
    assert_eq!(hold.paths.len(), 20);
    assert_eq!(hold.old_entries.len(), 1);
    assert_eq!(hold.old_entries[0].0, PathBuf::from("f00"));
    assert_eq!(hold.old_entries[0].1.hash, meta.hash);
    assert_eq!(hold.old_entries[0].1.size, meta.size);
    assert_eq!(hold.old_entries[0].1.modified_ms, meta.modified_ms);
    assert_eq!(
        engine
            .tombstone_paths_with_origin(TombstoneOrigin::Held)
            .len(),
        20
    );
    let st = client.status();
    assert_eq!(st.held_paths.len(), 20);
    assert_eq!(hold.client_ref, tripwire::client_ref("s1", &hold.paths));
    assert_eq!(hold.server_hold_id, None);
    assert!(matches!(
        &st.status,
        ClientShareStatus::WaitingAdmin { hold_id, count }
            if *hold_id == hold.client_ref && *count == 20
    ));
    assert_eq!(client.tripwire.lock().holds.len(), 1);

    // Same paths => same client_ref; record replaces instead of duplicating.
    let hold2 = client.record_client_rescan_hold("s1", &report).unwrap();
    assert_eq!(hold2.client_ref, hold.client_ref);
    assert_eq!(client.tripwire.lock().holds.len(), 1);
    // Missing hash parse: f00 recorded with valid hash string.
    let infos = engine.held_tombstone_infos();
    let f00 = infos
        .iter()
        .find(|(p, _, _)| p == Path::new("f00"))
        .unwrap();
    assert_eq!(f00.1, Some(crate::hex(&meta.hash)));
    assert_eq!(f00.2, Some(1234));
}

#[test]
fn reconstruct_client_holds_valid_and_corrupt_prev_hashes() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (client, engine) = test_client(root, "cli");
    // No held tombstones => no-op.
    client.reconstruct_client_holds("s1");
    assert!(client.tripwire.lock().holds.is_empty());

    let valid_hash = "0a".repeat(32);
    let bad_hex = "zz".repeat(32);
    let short_hash = "abcd".to_string();
    let stamp = crate::ledger::now_ms();
    engine.record_deletes_batch(
        &[
            (PathBuf::from("d_z.txt"), None, None),
            (PathBuf::from("d_bad.txt"), Some(bad_hex), Some(99)),
            (PathBuf::from("d_short.txt"), Some(short_hash), None),
            (PathBuf::from("d_valid.txt"), Some(valid_hash), Some(42)),
        ],
        stamp,
        "peer",
        TombstoneOrigin::Held,
    );
    client.reconstruct_client_holds("s1");
    let state = client.tripwire.lock();
    assert_eq!(state.holds.len(), 1);
    let hold = &state.holds[0];
    assert_eq!(hold.count, 4);
    assert_eq!(hold.paths.len(), 4);
    // paths are sorted.
    let mut sorted = hold.paths.clone();
    sorted.sort();
    assert_eq!(hold.paths, sorted);
    let find = |name: &str| {
        hold.old_entries
            .iter()
            .find(|(p, _)| p == Path::new(name))
            .unwrap()
            .1
            .clone()
    };
    assert_eq!(find("d_valid.txt").hash, [0x0a; 32]);
    assert_eq!(find("d_valid.txt").modified_ms, 42);
    assert_eq!(find("d_bad.txt").hash, [0u8; 32]);
    assert_eq!(find("d_bad.txt").modified_ms, 99);
    assert_eq!(find("d_short.txt").hash, [0u8; 32]);
    assert_eq!(find("d_short.txt").modified_ms, 0);
    assert_eq!(find("d_z.txt").hash, [0u8; 32]);
    drop(state);
    let st = client.status();
    assert_eq!(st.held_paths.len(), 4);
    assert!(matches!(st.status, ClientShareStatus::WaitingAdmin { .. }));

    // Re-running with same tombstones does not duplicate the hold.
    client.reconstruct_client_holds("s1");
    assert_eq!(client.tripwire.lock().holds.len(), 1);
}

#[test]
fn merge_held_entries_only_adds_missing_paths() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (client, engine) = test_client(root, "cli");
    engine
        .apply_bundle(&bundle("keep.txt", b"local", 500))
        .unwrap();
    let mut deleted: Vec<PathBuf> = (0..19).map(|i| PathBuf::from(format!("f{i:02}"))).collect();
    deleted.push(PathBuf::from("keep.txt"));
    let keep_meta = file_meta("keep.txt", b"held-old", 10);
    let new_meta = file_meta("f19", b"new", 20);
    let report = ScanTripwireReport {
        pre_manifest_entries: 100,
        deleted_paths: deleted,
        removed_entries: vec![
            (PathBuf::from("keep.txt"), keep_meta),
            (PathBuf::from("f19"), new_meta.clone()),
        ],
    };
    client.record_client_rescan_hold("s1", &report).unwrap();
    let mut local = engine.get_manifest();
    client.merge_held_entries(&mut local);
    // Existing manifest entry was not overwritten.
    assert_eq!(local.files[&PathBuf::from("keep.txt")].size, 5);
    // Missing held entry was inserted from hold.old_entries.
    assert_eq!(local.files[&PathBuf::from("f19")].hash, new_meta.hash);
}

#[test]
fn send_tripwire_reports_sends_each_hold() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (client, _engine) = test_client(root, "cli");
    let mut deleted: Vec<PathBuf> = (0..19).map(|i| PathBuf::from(format!("f{i:02}"))).collect();
    deleted.push(PathBuf::from("f19"));
    let report = ScanTripwireReport {
        pre_manifest_entries: 100,
        deleted_paths: deleted,
        removed_entries: vec![],
    };
    let hold = client.record_client_rescan_hold("s1", &report).unwrap();
    {
        let mut state = client.tripwire.lock();
        state.holds.push(ClientHold {
            client_ref: "ref-2".into(),
            server_hold_id: None,
            paths: vec![PathBuf::from("z"), PathBuf::from("a")],
            count: 2,
            old_entries: vec![],
        });
    }
    let (conn, peer) = loopback_pair();
    client.send_tripwire_reports(&conn).unwrap();
    let mut reports = Vec::new();
    for _ in 0..2 {
        match recv_msg(&peer) {
            Message::TripwireReport {
                client_ref,
                count,
                sample,
            } => reports.push((client_ref, count, sample)),
            other => panic!("unexpected {other:?}"),
        }
    }
    let first = reports
        .iter()
        .find(|(id, _, _)| *id == hold.client_ref)
        .unwrap();
    assert_eq!(first.1, 20);
    assert_eq!(first.2.len(), 20);
    let second = reports.iter().find(|(id, _, _)| id == "ref-2").unwrap();
    assert_eq!(second.1, 2);
    assert_eq!(second.2, vec![PathBuf::from("a"), PathBuf::from("z")]);
}

#[test]
fn handle_server_resolved_unknown_is_noop_and_discard_chunks() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (client, engine) = test_client(root, "cli");
    let (conn0, peer0) = loopback_pair();
    // Unknown hold id: nothing changes and connection stays open.
    client.handle_server_resolved(&conn0, "missing", true, vec![], true);
    assert!(client.status().held_paths.is_empty());
    peer0.send(&Message::Ping).unwrap();
    conn0.shutdown();
    let _ = peer0.recv_timeout(Duration::from_millis(50));

    // Build a real hold with 20 deleted paths.
    let deleted: Vec<PathBuf> = (0..20).map(|i| PathBuf::from(format!("f{i:02}"))).collect();
    let report = ScanTripwireReport {
        pre_manifest_entries: 100,
        deleted_paths: deleted.clone(),
        removed_entries: vec![],
    };
    let hold = client.record_client_rescan_hold("s1", &report).unwrap();
    engine.journal().upsert(PathBuf::from("f00"), 1, None).unwrap();
    let (conn, peer) = loopback_pair();
    // Chunk 1: discard=false done=false accumulates pending and returns.
    client.handle_server_resolved(
        &conn,
        &hold.client_ref,
        true,
        vec![PathBuf::from("extra1")],
        false,
    );
    assert!(engine
        .ledger_snapshot()
        .contains_including_held(Path::new("f00")));
    assert!(client
        .tripwire
        .lock()
        .pending_discard
        .get(&hold.client_ref)
        .is_some());
    // Chunk 2: done=true forgets pending+hold paths and shuts conn down.
    client.handle_server_resolved(
        &conn,
        &hold.client_ref,
        true,
        vec![PathBuf::from("extra2")],
        true,
    );
    assert!(client.tripwire.lock().holds.is_empty());
    assert!(client.tripwire.lock().pending_discard.is_empty());
    assert!(engine
        .tombstone_paths_with_origin(TombstoneOrigin::Held)
        .is_empty());
    assert!(engine.journal().is_empty());
    let st = client.status();
    assert!(st.held_paths.is_empty());
    assert_eq!(st.status, ClientShareStatus::Online);
    wait_closed(&peer);

    // Known only via pending_discard with no hold entry in `holds`.
    let (conn2, peer2) = loopback_pair();
    client
        .tripwire
        .lock()
        .pending_discard
        .insert("p-only".into(), vec![PathBuf::from("x")]);
    client.handle_server_resolved(&conn2, "p-only", true, vec![], true);
    assert!(client.tripwire.lock().pending_discard.is_empty());
    wait_closed(&peer2);
    // Confirm against unknown hold id is ignored.
    let (conn3, peer3) = loopback_pair();
    client.handle_server_resolved(&conn3, "nope", false, vec![], true);
    assert!(client.status().held_paths.is_empty());
    peer3.send(&Message::Ping).unwrap();
    conn3.shutdown();
    let _ = peer3.recv_timeout(Duration::from_millis(100));
}

#[test]
fn handle_server_resolved_confirm_and_inbound_hold_paths() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (client, engine) = test_client(root, "cli");
    let deleted: Vec<PathBuf> = (0..20).map(|i| PathBuf::from(format!("f{i:02}"))).collect();
    let report = ScanTripwireReport {
        pre_manifest_entries: 100,
        deleted_paths: deleted.clone(),
        removed_entries: vec![],
    };
    let hold = client.record_client_rescan_hold("s1", &report).unwrap();
    let (conn, peer) = loopback_pair();
    client.handle_server_resolved(&conn, &hold.client_ref, false, vec![], true);
    assert!(client.tripwire.lock().holds.is_empty());
    assert!(engine
        .tombstone_paths_with_origin(TombstoneOrigin::Held)
        .is_empty());
    assert_eq!(
        engine
            .tombstone_paths_with_origin(TombstoneOrigin::Other)
            .len(),
        20
    );
    let st = client.status();
    assert!(st.held_paths.is_empty());
    assert_eq!(st.status, ClientShareStatus::Online);
    wait_closed(&peer);

    // Known only as waiting_inbound_hold: confirm clears it and status.
    let (conn2, peer2) = loopback_pair();
    {
        let mut t = client.tripwire.lock();
        t.waiting_inbound_hold = Some(("inbound-1".into(), 5));
    }
    client.set_status(ClientShareStatus::WaitingAdmin {
        hold_id: "inbound-1".into(),
        count: 5,
    });
    client.handle_server_resolved(&conn2, "inbound-1", false, vec![], true);
    assert!(client.tripwire.lock().waiting_inbound_hold.is_none());
    assert_eq!(client.status().status, ClientShareStatus::Online);
    wait_closed(&peer2);

    // Non-matching WaitingAdmin hold id is preserved on confirm.
    let (conn3, peer3) = loopback_pair();
    client.set_status(ClientShareStatus::WaitingAdmin {
        hold_id: "other".into(),
        count: 1,
    });
    {
        let mut t = client.tripwire.lock();
        t.waiting_inbound_hold = Some(("inbound-2".into(), 1));
    }
    client.handle_server_resolved(&conn3, "inbound-2", false, vec![], true);
    assert!(matches!(
        client.status().status,
        ClientShareStatus::WaitingAdmin { .. }
    ));
    wait_closed(&peer3);
}

#[test]
fn handle_permission_denied_live_paths_and_noop() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (_client, engine) = test_client(root, "cli");
    let status: SharedClientStatus =
        Arc::new(parking_lot::RwLock::new(ClientStatusInfo::default()));
    let gs = new_shared_state();

    handle_permission_denied_live(&engine, &status, &None, "empty", &[]);
    assert!(status.read().permission_denied.is_empty());

    engine.journal().upsert(PathBuf::from("p"), 1, None).unwrap();
    engine.record_delete(PathBuf::from("p"), 1, "cli", None, None);
    handle_permission_denied_live(
        &engine,
        &status,
        &Some(gs.clone()),
        "denied",
        &[PathBuf::from("p")],
    );
    assert_eq!(status.read().permission_denied, vec![PathBuf::from("p")]);
    assert!(engine.journal().is_empty());
    assert!(engine.ledger_snapshot().is_empty());
    assert!(gs
        .read()
        .log
        .entries()
        .iter()
        .any(|e| e.contains("Permission denied for 1 path(s): denied")));
}

#[test]
fn handle_resolved_live_unknown_discard_confirm() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (_client, engine) = test_client(root, "cli");
    let status: SharedClientStatus =
        Arc::new(parking_lot::RwLock::new(ClientStatusInfo::default()));
    let tripwire = Arc::new(Mutex::new(ClientTripwireState::default()));

    // Unknown id -> no-op.
    let (conn0, peer0) = loopback_pair();
    handle_resolved_live(
        &engine,
        &tripwire,
        &status,
        &conn0,
        "unknown",
        true,
        vec![],
        true,
    );
    peer0.send(&Message::Ping).unwrap();
    conn0.shutdown();
    let _ = peer0.recv_timeout(Duration::from_millis(50));

    // Seed a hold and held tombstone/journal.
    let deleted: Vec<PathBuf> = (0..20).map(|i| PathBuf::from(format!("f{i:02}"))).collect();
    engine.record_deletes_batch(
        &deleted
            .iter()
            .map(|p| (p.clone(), None, None))
            .collect::<Vec<_>>(),
        crate::ledger::now_ms(),
        "peer",
        TombstoneOrigin::Held,
    );
    engine.journal().upsert(PathBuf::from("f00"), 1, None).unwrap();
    {
        let mut t = tripwire.lock();
        t.holds.push(ClientHold {
            client_ref: "hold-d".into(),
            server_hold_id: None,
            paths: deleted.clone(),
            count: 20,
            old_entries: vec![],
        });
        t.pending_discard
            .insert("hold-d".into(), vec![PathBuf::from("extra")]);
    }
    {
        let mut s = status.write();
        s.held_paths = deleted.clone();
        s.status = ClientShareStatus::WaitingAdmin {
            hold_id: "hold-d".into(),
            count: 20,
        };
    }
    let (conn1, peer1) = loopback_pair();
    // discard=false done=false just accumulates.
    handle_resolved_live(
        &engine,
        &tripwire,
        &status,
        &conn1,
        "hold-d",
        true,
        vec![PathBuf::from("more")],
        false,
    );
    assert!(engine
        .ledger_snapshot()
        .contains_including_held(Path::new("f00")));
    // done=true forgets everything and shuts down.
    handle_resolved_live(
        &engine,
        &tripwire,
        &status,
        &conn1,
        "hold-d",
        true,
        vec![],
        true,
    );
    assert!(tripwire.lock().holds.is_empty());
    assert!(engine
        .tombstone_paths_with_origin(TombstoneOrigin::Held)
        .is_empty());
    assert!(engine.journal().is_empty());
    assert!(status.read().held_paths.is_empty());
    assert_eq!(status.read().status, ClientShareStatus::Online);
    wait_closed(&peer1);

    // Confirm path releases hold tombstones to Other.
    engine.record_deletes_batch(
        &deleted
            .iter()
            .map(|p| (p.clone(), None, None))
            .collect::<Vec<_>>(),
        crate::ledger::now_ms(),
        "peer",
        TombstoneOrigin::Held,
    );
    {
        let mut t = tripwire.lock();
        t.holds.push(ClientHold {
            client_ref: "hold-c".into(),
            server_hold_id: None,
            paths: deleted.clone(),
            count: 20,
            old_entries: vec![],
        });
        t.waiting_inbound_hold = Some(("hold-c".into(), 20));
    }
    {
        let mut s = status.write();
        s.held_paths = deleted.clone();
        s.status = ClientShareStatus::WaitingAdmin {
            hold_id: "hold-c".into(),
            count: 20,
        };
    }
    let (conn2, peer2) = loopback_pair();
    handle_resolved_live(
        &engine,
        &tripwire,
        &status,
        &conn2,
        "hold-c",
        false,
        vec![],
        true,
    );
    assert!(tripwire.lock().holds.is_empty());
    assert!(tripwire.lock().waiting_inbound_hold.is_none());
    assert!(engine
        .tombstone_paths_with_origin(TombstoneOrigin::Held)
        .is_empty());
    assert_eq!(
        engine
            .tombstone_paths_with_origin(TombstoneOrigin::Other)
            .len(),
        20
    );
    assert!(status.read().held_paths.is_empty());
    assert_eq!(status.read().status, ClientShareStatus::Online);
    wait_closed(&peer2);
}

#[test]
fn tripwire_report_ack_binds_server_id_and_routes_resolution() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (client, engine) = test_client(root, "cli");
    let deleted: Vec<PathBuf> = (0..20).map(|i| PathBuf::from(format!("f{i:02}"))).collect();
    let report = ScanTripwireReport {
        pre_manifest_entries: 100,
        deleted_paths: deleted.clone(),
        removed_entries: vec![],
    };
    let hold = client.record_client_rescan_hold("s1", &report).unwrap();
    let cref = hold.client_ref.clone();
    assert!(hold.server_hold_id.is_none());

    // Rejection ack: local held state/tombstones stay, status stays WaitingAdmin.
    handle_tripwire_report_ack(
        &client.tripwire,
        &client.status,
        &cref,
        None,
        20,
        Some("count must be at least the sample length".into()),
    );
    assert!(client.tripwire.lock().holds[0].server_hold_id.is_none());
    assert_eq!(
        engine
            .tombstone_paths_with_origin(TombstoneOrigin::Held)
            .len(),
        20
    );
    assert!(matches!(
        client.status().status,
        ClientShareStatus::WaitingAdmin { .. }
    ));

    // Accepted ack binds the server-generated hold id and updates status id.
    handle_tripwire_report_ack(
        &client.tripwire,
        &client.status,
        &cref,
        Some("server-hold-7".into()),
        20,
        None,
    );
    assert_eq!(
        client.tripwire.lock().holds[0].server_hold_id.as_deref(),
        Some("server-hold-7")
    );
    match &client.status().status {
        ClientShareStatus::WaitingAdmin { hold_id, count } => {
            assert_eq!(hold_id, "server-hold-7");
            assert_eq!(*count, 20);
        }
        other => panic!("expected WaitingAdmin, got {other:?}"),
    }
    // Unknown client_ref ack is ignored (no error/panic).
    handle_tripwire_report_ack(
        &client.tripwire,
        &client.status,
        "unknown-ref",
        Some("other-hold".into()),
        1,
        None,
    );
    assert_eq!(client.tripwire.lock().holds.len(), 1);

    // Resolution delivered with the server id resolves the hold via binding.
    let (conn, peer) = loopback_pair();
    client.handle_server_resolved(&conn, "server-hold-7", false, vec![], true);
    assert!(client.tripwire.lock().holds.is_empty());
    assert!(engine
        .tombstone_paths_with_origin(TombstoneOrigin::Held)
        .is_empty());
    assert_eq!(
        engine
            .tombstone_paths_with_origin(TombstoneOrigin::Other)
            .len(),
        20
    );
    assert_eq!(client.status().status, ClientShareStatus::Online);
    wait_closed(&peer);
}

#[test]
fn client_compute_deletes_to_push_ignores_held_tombstones() {
    use crate::protocol::Manifest;
    use std::collections::HashMap;
    let f = PathBuf::from("f.txt");
    let mut remote = Manifest {
        files: HashMap::new(),
        node_id: "server".into(),
    };
    remote.files.insert(
        f.clone(),
        FileMetadata {
            rel_path: f.clone(),
            size: 3,
            hash: [1u8; 32],
            modified_ms: 100,
            change_sequence: 0,
            is_dir: false,
        },
    );
    let local = Manifest {
        files: HashMap::new(),
        node_id: "client".into(),
    };
    let mut ledger = DeletionLedger::new();
    ledger.record_with_origin(
        f.clone(),
        500,
        "client".into(),
        None,
        None,
        TombstoneOrigin::Held,
    );
    assert!(compute_deletes_to_push(&local, &remote, &ledger).is_empty());
    ledger.set_origin(&[f.clone()], TombstoneOrigin::Other);
    assert_eq!(compute_deletes_to_push(&local, &remote, &ledger).len(), 1);
}
