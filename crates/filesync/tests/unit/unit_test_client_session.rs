use super::*;
use crate::action_journal::JournalEntry;
use crate::common::PendingChanges;
use crate::exclusions::{ExclusionConfig, Exclusions};
use crate::gui::state::{new_shared_state, ConnectionStatus};
use crate::ledger::TombstoneOrigin;
use crate::protocol::{FileMetadata, Manifest, Message};
use crate::sync_engine::SyncEngine;
use bytehive_core::shares::Role;
use bytehive_core::MessageBus;
use std::collections::HashMap;
use std::net::{TcpListener, TcpStream};
use std::sync::OnceLock;
use std::time::SystemTime;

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

fn old_mtime(path: &Path) {
    let old = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
    filetime::set_file_mtime(path, filetime::FileTime::from(old)).unwrap();
}

fn write_old(root: &Path, rel: &str, content: &[u8]) -> PathBuf {
    let p = root.join(rel);
    if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(&p, content).unwrap();
    old_mtime(&p);
    PathBuf::from(rel)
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

fn recv_none(conn: &Connection, wait: Duration) -> bool {
    let deadline = Instant::now() + wait;
    loop {
        match conn.recv_timeout(Duration::from_millis(25)) {
            Ok(_) => return false,
            Err(e)
                if e.kind() == io::ErrorKind::TimedOut || e.kind() == io::ErrorKind::WouldBlock =>
            {
                if Instant::now() >= deadline {
                    return true;
                }
            }
            Err(_) => return true,
        }
    }
}


#[test]
fn await_action_ack_handles_ack_and_interleaved_messages() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (client, engine) = test_client(root, "cli");
    let gs = new_shared_state();
    let (conn, peer) = loopback_pair();

    // Direct ack (and partial ack debug path).
    peer.send(&Message::ActionBatchAck { upto_seq: 3 }).unwrap();
    let got = await_action_ack(
        &conn,
        5,
        &engine,
        &client.status,
        &Some(gs.clone()),
        &client.tripwire,
    )
    .unwrap();
    assert_eq!(got, 3);

    // PermissionDenied interleaved then ack.
    engine
        .journal()
        .upsert(PathBuf::from("deny.txt"), 1, None)
        .unwrap();
    engine.record_delete(PathBuf::from("deny.txt"), 1, "cli", None, None);
    peer.send(&Message::PermissionDenied {
        reason: "no".into(),
        paths: vec![PathBuf::from("deny.txt")],
    })
    .unwrap();
    peer.send(&Message::ActionBatchAck { upto_seq: 1 }).unwrap();
    let got = await_action_ack(
        &conn,
        1,
        &engine,
        &client.status,
        &Some(gs.clone()),
        &client.tripwire,
    )
    .unwrap();
    assert_eq!(got, 1);
    assert_eq!(
        client.status.read().permission_denied,
        vec![PathBuf::from("deny.txt")]
    );
    assert!(engine.journal().is_empty());

    // TripwireReportAck (unknown ref) is ignored without error.
    peer.send(&Message::TripwireReportAck {
        client_ref: "unknown-ref".into(),
        hold_id: None,
        count: 0,
        reason: Some("rejected".into()),
    })
    .unwrap();
    // AccessChanged interleaved then ack.
    peer.send(&Message::AccessChanged {
        regions: vec![("".into(), Role::Viewer)],
    })
    .unwrap();
    peer.send(&Message::ActionBatchAck { upto_seq: 2 }).unwrap();
    await_action_ack(
        &conn,
        2,
        &engine,
        &client.status,
        &Some(gs.clone()),
        &client.tripwire,
    )
    .unwrap();
    assert!(!engine.can_write(Path::new("ro/x")));
    assert_eq!(client.status.read().status, ClientShareStatus::ReadOnly);

    // AccessRevoked returns error and sets status.
    peer.send(&Message::AccessRevoked {
        reason: "gone".into(),
    })
    .unwrap();
    let err = await_action_ack(
        &conn,
        2,
        &engine,
        &client.status,
        &Some(gs.clone()),
        &client.tripwire,
    )
    .unwrap_err();
    assert!(err.to_string().contains("access_revoked"));
    assert_eq!(client.status.read().status, ClientShareStatus::Revoked);

    // TripwireHold returns WouldBlock and sets waiting state.
    peer.send(&Message::TripwireHold {
        hold_id: "h1".into(),
        count: 4,
    })
    .unwrap();
    let err = await_action_ack(
        &conn,
        2,
        &engine,
        &client.status,
        &Some(gs.clone()),
        &client.tripwire,
    )
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
    assert!(err.to_string().contains("tripwire_hold"));
    assert_eq!(
        client.tripwire.lock().waiting_inbound_hold,
        Some(("h1".into(), 4))
    );
    assert!(matches!(
        client.status.read().status,
        ClientShareStatus::WaitingAdmin { .. }
    ));

    // Unexpected message returns InvalidData.
    peer.send(&Message::SyncComplete).unwrap();
    let err = await_action_ack(
        &conn,
        2,
        &engine,
        &client.status,
        &Some(gs.clone()),
        &client.tripwire,
    )
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(err.to_string().contains("expected ActionBatchAck"));

    // TripwireResolved returns Interrupted after handling.
    client.set_status(ClientShareStatus::WaitingAdmin {
        hold_id: "h1".into(),
        count: 4,
    });
    peer.send(&Message::TripwireResolved {
        hold_id: "h1".into(),
        discard: false,
        paths: vec![],
        done: true,
    })
    .unwrap();
    let err = await_action_ack(
        &conn,
        2,
        &engine,
        &client.status,
        &Some(gs),
        &client.tripwire,
    )
    .unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::Interrupted);
    assert!(err.to_string().contains("tripwire_resync"));
    assert!(client.tripwire.lock().waiting_inbound_hold.is_none());
    assert_eq!(client.status.read().status, ClientShareStatus::Online);
}

#[test]
fn await_action_ack_live_receives_and_disconnects() {
    let dir = tempfile::tempdir().unwrap();
    let (conn, _peer) = loopback_pair();
    let (tx, rx) = bounded::<u64>(4);
    tx.send(1).unwrap();
    let got = await_action_ack_live(&rx, &conn, 5).unwrap();
    assert_eq!(got, 1);
    tx.send(7).unwrap();
    assert_eq!(await_action_ack_live(&rx, &conn, 5).unwrap(), 7);
    drop(tx);
    let err = await_action_ack_live(&rx, &conn, 1).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
    let _ = dir;
}

#[test]
fn compute_deletes_to_push_filters_and_sorts() {
    let mut local_files = HashMap::new();
    local_files.insert(PathBuf::from("local.txt"), file_meta("local.txt", b"x", 10));
    let mut remote_files = HashMap::new();
    for (path, mtime) in [
        ("newer_b.txt", 100u64),
        ("newer_a.txt", 100),
        ("older.txt", 200),
    ] {
        remote_files.insert(PathBuf::from(path), file_meta(path, b"r", mtime));
    }
    let local = Manifest {
        files: local_files,
        node_id: "l".into(),
    };
    let remote = Manifest {
        files: remote_files,
        node_id: "r".into(),
    };
    let mut ledger = DeletionLedger::new();
    // local copy present -> skip (even though remote absent)
    ledger.record(PathBuf::from("local.txt"), 999, "n".into(), None, None);
    // remote absent -> skip
    ledger.record(PathBuf::from("only_local.txt"), 999, "n".into(), None, None);
    // tombstone not newer than remote -> skip
    ledger.record(PathBuf::from("older.txt"), 200, "n".into(), None, None);
    // newer -> pushed, sorted by path with deleter preserved
    ledger.record(
        PathBuf::from("newer_b.txt"),
        300,
        "peer-b".into(),
        None,
        None,
    );
    ledger.record(
        PathBuf::from("newer_a.txt"),
        300,
        "peer-a".into(),
        None,
        None,
    );
    let out = compute_deletes_to_push(&local, &remote, &ledger);
    assert_eq!(
        out,
        vec![
            (PathBuf::from("newer_a.txt"), 300, "peer-a".to_string()),
            (PathBuf::from("newer_b.txt"), 300, "peer-b".to_string()),
        ]
    );
}

#[test]
fn decide_upsert_cases() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (client, engine) = test_client(root, "cli");
    let entry = |op: JournalOp, path: &str, ms: u64| JournalEntry {
        seq: 1,
        op,
        path: PathBuf::from(path),
        action_ms: ms,

        base_hash: None,
    };

    // Not writable -> Settled.
    write_old(root, "ro.txt", b"ro");
    client.apply_access_changed(vec![("".into(), Role::Viewer)]);
    assert!(matches!(
        decide(&engine, "cli", &entry(JournalOp::Upsert, "ro.txt", 10), 2),
        Decision::Settled
    ));
    client.apply_access_changed(vec![("".into(), Role::Editor)]);

    // Missing path -> Settled.
    assert!(matches!(
        decide(&engine, "cli", &entry(JournalOp::Upsert, "gone.txt", 10), 0),
        Decision::Settled
    ));

    // Held path -> Settled.
    let held = write_old(root, "held.txt", b"h");
    engine.record_deletes_batch(
        &[(held.clone(), None, None)],
        100,
        "peer",
        TombstoneOrigin::Held,
    );
    assert!(matches!(
        decide(&engine, "cli", &entry(JournalOp::Upsert, "held.txt", 10), 1),
        Decision::Settled
    ));

    // Unstable (brand new mtime) -> Stop.
    std::fs::write(root.join("fresh.txt"), b"fresh").unwrap();
    assert!(matches!(
        decide(
            &engine,
            "cli",
            &entry(JournalOp::Upsert, "fresh.txt", 10),
            5
        ),
        Decision::Stop
    ));

    // Tombstone strictly newer than action -> trash local copy, Settled.
    let beaten = write_old(root, "beaten.txt", b"beaten");
    engine.scan().unwrap();
    engine.record_delete(PathBuf::from("beaten.txt"), 200, "peer", None, None);
    assert!(matches!(
        decide(
            &engine,
            "cli",
            &entry(JournalOp::Upsert, "beaten.txt", 100),
            6
        ),
        Decision::Settled
    ));
    assert!(!root.join("beaten.txt").exists());
    assert!(engine.ledger_snapshot().contains(&beaten));

    // Normal -> Send(Upsert), stages live action.
    let ok = write_old(root, "ok.txt", b"ok");
    engine.scan().unwrap();
    match decide(&engine, "cli", &entry(JournalOp::Upsert, "ok.txt", 123), 2) {
        Decision::Send(Wire::Upsert {
            path,
            action_ms,
            size,

            base_hash: None,
        }) => {
            assert_eq!(path, ok);
            assert_eq!(action_ms, 123);
            assert_eq!(size, 2);
        }
        _ => panic!("expected Send Upsert"),
    }
    assert_eq!(
        engine.ledger_snapshot().alive_since(Path::new("ok.txt")),
        123
    );
}

#[test]
fn decide_rename_and_delete_cases() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (client, engine) = test_client(root, "cli");
    let entry = |op: JournalOp, path: &str, ms: u64| JournalEntry {
        seq: 1,
        op,
        path: PathBuf::from(path),
        action_ms: ms,

        base_hash: None,
    };

    // Rename blocked by read-only policy -> Settled.
    client.apply_access_changed(vec![("".into(), Role::Viewer)]);
    assert!(matches!(
        decide(
            &engine,
            "cli",
            &entry(
                JournalOp::Rename {
                    to: PathBuf::from("b.txt"),
                },
                "a.txt",
                10
            ),
            0
        ),
        Decision::Settled
    ));
    client.apply_access_changed(vec![("".into(), Role::Editor)]);

    // Rename blocked by held source/target -> Settled.
    engine.record_deletes_batch(
        &[(PathBuf::from("hsrc"), None, None)],
        50,
        "peer",
        TombstoneOrigin::Held,
    );
    assert!(matches!(
        decide(
            &engine,
            "cli",
            &entry(
                JournalOp::Rename {
                    to: PathBuf::from("hdst"),
                },
                "hsrc",
                10
            ),
            0
        ),
        Decision::Settled
    ));

    // Rename target covered by newer tombstone and source still exists:
    // delete target, keep source, Settled.
    write_old(root, "src1", b"src1");
    write_old(root, "dst1", b"dst1");
    engine.scan().unwrap();
    engine.record_delete(PathBuf::from("dst1"), 200, "peer", None, None);
    assert!(matches!(
        decide(
            &engine,
            "cli",
            &entry(
                JournalOp::Rename {
                    to: PathBuf::from("dst1"),
                },
                "src1",
                100
            ),
            0
        ),
        Decision::Settled
    ));
    assert!(root.join("src1").exists());
    assert!(!root.join("dst1").exists());

    // Rename target covered by tombstone and source missing:
    // returns Send(Delete) for the source.
    write_old(root, "dst2", b"dst2");
    engine.scan().unwrap();
    engine.record_delete(PathBuf::from("dst2"), 200, "peer", None, None);
    match decide(
        &engine,
        "cli",
        &entry(
            JournalOp::Rename {
                to: PathBuf::from("dst2"),
            },
            "src2-missing",
            100,
        ),
        0,
    ) {
        Decision::Send(Wire::Delete { path, action_ms }) => {
            assert_eq!(path, PathBuf::from("src2-missing"));
            assert_eq!(action_ms, 100);
        }
        _ => panic!("expected Send Delete"),
    }

    // Normal rename -> Send(Rename), stages live action on target.
    match decide(
        &engine,
        "cli",
        &entry(
            JournalOp::Rename {
                to: PathBuf::from("dst3"),
            },
            "src3",
            321,
        ),
        0,
    ) {
        Decision::Send(Wire::Rename {
            from,
            to,
            action_ms,
        }) => {
            assert_eq!(from, PathBuf::from("src3"));
            assert_eq!(to, PathBuf::from("dst3"));
            assert_eq!(action_ms, 321);
        }
        _ => panic!("expected Send Rename"),
    }
    assert_eq!(engine.ledger_snapshot().alive_since(Path::new("dst3")), 321);

    // Delete blocked by read-only -> Settled.
    client.apply_access_changed(vec![("".into(), Role::Viewer)]);
    assert!(matches!(
        decide(&engine, "cli", &entry(JournalOp::Delete, "x", 10), 0),
        Decision::Settled
    ));
    client.apply_access_changed(vec![("".into(), Role::Editor)]);

    // Delete blocked by held path -> Settled.
    engine.record_deletes_batch(
        &[(PathBuf::from("held-del"), None, None)],
        50,
        "peer",
        TombstoneOrigin::Held,
    );
    assert!(matches!(
        decide(&engine, "cli", &entry(JournalOp::Delete, "held-del", 10), 0),
        Decision::Settled
    ));

    // Delete of recreated/existing path -> keep content, Settled.
    write_old(root, "recreated.txt", b"r");
    assert!(matches!(
        decide(
            &engine,
            "cli",
            &entry(JournalOp::Delete, "recreated.txt", 10),
            0
        ),
        Decision::Settled
    ));

    // Normal delete -> Send(Delete), stages tombstone.
    match decide(&engine, "cli", &entry(JournalOp::Delete, "gone.txt", 77), 0) {
        Decision::Send(Wire::Delete { path, action_ms }) => {
            assert_eq!(path, PathBuf::from("gone.txt"));
            assert_eq!(action_ms, 77);
        }
        _ => panic!("expected Send Delete"),
    }
    assert_eq!(
        engine
            .ledger_snapshot()
            .get(Path::new("gone.txt"))
            .unwrap()
            .deleted_at_ms,
        77
    );
}

#[test]
fn drain_action_journal_empty_stop_partial_and_wire_order() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (client, engine) = test_client(root, "cli");
    let _ = client;

    // Empty journal -> default stats.
    let mut send = |_m: Message| Ok(());
    let mut ack = |u: u64| Ok(u);
    let stats = drain_action_journal(&engine, &mut send, &mut ack).unwrap();
    assert_eq!(stats, DrainStats::default());

    // Unstable file stops the pass without sending/acking.
    std::fs::write(root.join("fresh.txt"), b"fresh").unwrap();
    engine
        .journal()
        .upsert(PathBuf::from("fresh.txt"), 10, None)
        .unwrap();
    let mut sent: Vec<Message> = Vec::new();
    let mut send_err = |m: Message| -> io::Result<()> {
        sent.push(m);
        Ok(())
    };
    let mut panicky_ack = |_u: u64| -> io::Result<u64> {
        panic!("must not await ack when stopping unstable");
    };
    let stats = drain_action_journal(&engine, &mut send_err, &mut panicky_ack).unwrap();
    assert!(stats.stopped_unstable);
    assert_eq!(stats.settled_entries, 0);
    assert!(sent.is_empty());
    assert_eq!(engine.journal().len(), 1);
    engine
        .journal()
        .forget_paths(&[PathBuf::from("fresh.txt")])
        .unwrap();

    // Partial ack: only entries <= ack are settled; remainder stays.
    write_old(root, "p1.txt", b"one");
    write_old(root, "p2.txt", b"two");
    engine.scan().unwrap();
    engine.journal().upsert(PathBuf::from("p1.txt"), 1, None).unwrap();
    engine.journal().upsert(PathBuf::from("p2.txt"), 2, None).unwrap();
    let seqs: Vec<u64> = engine.journal().snapshot().iter().map(|e| e.seq).collect();
    assert_eq!(seqs.len(), 2);
    let (first_seq, last_seq) = (seqs[0], seqs[1]);
    let mut sent: Vec<Message> = Vec::new();
    let mut send = |m: Message| -> io::Result<()> {
        sent.push(m);
        Ok(())
    };
    let mut ack = |_u: u64| -> io::Result<u64> { Ok(first_seq) };
    let stats = drain_action_journal(&engine, &mut send, &mut ack).unwrap();
    assert_eq!(stats.settled_entries, 1);
    assert_eq!(stats.acked_upto, first_seq);
    assert_eq!(stats.files_sent, 2);
    assert_eq!(stats.bytes_sent, 6);
    let remaining: Vec<_> = engine
        .journal()
        .snapshot()
        .into_iter()
        .map(|e| e.path)
        .collect();
    assert_eq!(remaining, vec![PathBuf::from("p2.txt")]);
    let last = sent.last().unwrap();
    match last {
        Message::ActionBatchEnd { upto_seq } => assert_eq!(*upto_seq, last_seq),
        other => panic!("expected ActionBatchEnd, got {other:?}"),
    }
    // Ack larger than upto is clamped.
    let mut send = |_m: Message| Ok(());
    let mut huge_ack = |_u: u64| -> io::Result<u64> { Ok(999) };
    let stats = drain_action_journal(&engine, &mut send, &mut huge_ack).unwrap();
    assert_eq!(stats.settled_entries, 1);
    assert_eq!(stats.acked_upto, last_seq);
    assert!(engine.journal().is_empty());

    // Rename/delete ordering: upserts are streamed before each
    // rename/delete, and ActionBatchEnd closes the chunk.
    write_old(root, "u.txt", b"u");
    engine.scan().unwrap();
    engine.journal().upsert(PathBuf::from("u.txt"), 10, None).unwrap();
    engine
        .journal()
        .rename(PathBuf::from("rfrom.txt"), PathBuf::from("rto.txt"), 11)
        .unwrap();
    engine
        .journal()
        .delete(PathBuf::from("gone.txt"), 12)
        .unwrap();
    let mut sent: Vec<Message> = Vec::new();
    let mut send = |m: Message| -> io::Result<()> {
        sent.push(m);
        Ok(())
    };
    let mut ack = |u: u64| -> io::Result<u64> { Ok(u) };
    let stats = drain_action_journal(&engine, &mut send, &mut ack).unwrap();
    let rename_pos = sent
        .iter()
        .position(|m| matches!(m, Message::Rename { .. }))
        .expect("rename sent");
    let delete_pos = sent
        .iter()
        .position(|m| matches!(m, Message::Delete { .. }))
        .expect("delete sent");
    assert!(rename_pos < delete_pos);
    assert!(matches!(sent.last(), Some(Message::ActionBatchEnd { .. })));
    assert!(sent[..rename_pos]
        .iter()
        .any(|m| matches!(m, Message::Bundle(_))));
    assert!(stats.settled_entries >= 2);
    assert_eq!(
        engine.ledger_snapshot().alive_since(Path::new("rto.txt")),
        11
    );
    assert!(engine.ledger_snapshot().contains(Path::new("gone.txt")));
}

#[test]
fn send_paths_to_server_filters_excluded_paths() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (_client, engine) = test_client(root, "cli");
    engine.set_exclusions(Arc::new(Exclusions::compile(&ExclusionConfig {
        exclude_patterns: vec!["*.log".into()],
        exclude_regex: vec![],
    })));
    write_old(root, "skip.log", b"secret");
    write_old(root, "ok.txt", b"hello");
    engine.scan().unwrap();
    let gs = new_shared_state();
    {
        let mut s = gs.write();
        s.status = ConnectionStatus::Idle;
        s.files_sent = 3;
        s.bytes_sent = 30;
    }
    let (conn, peer) = loopback_pair();

    send_paths_to_server(
        &engine,
        &conn,
        &None,
        &Some(gs.clone()),
        vec![PathBuf::from("skip.log"), PathBuf::from("ok.txt")],
    )
    .unwrap();
    match recv_msg(&peer) {
        Message::Bundle(b) => {
            let paths: Vec<PathBuf> = b
                .files
                .iter()
                .map(|f| f.metadata.rel_path.clone())
                .collect();
            assert_eq!(paths, vec![PathBuf::from("ok.txt")]);
        }
        other => panic!("expected Bundle for ok.txt, got {other:?}"),
    }
    let snap = gs.read().clone();
    assert_eq!(snap.files_sent, 4);
    assert_eq!(snap.bytes_sent, 35);
    assert_eq!(snap.transfer_done, 5);

    // A batch consisting solely of excluded paths sends nothing and does not
    // adjust cumulative counters.
    send_paths_to_server(
        &engine,
        &conn,
        &None,
        &Some(gs.clone()),
        vec![PathBuf::from("skip.log")],
    )
    .unwrap();
    assert!(recv_none(&peer, Duration::from_millis(100)));
    let snap = gs.read().clone();
    assert_eq!(snap.files_sent, 4);
    assert_eq!(snap.bytes_sent, 35);
}

#[test]
fn flush_to_server_skips_excluded_renames_ready_and_deletes() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (_client, engine) = test_client(root, "cli");
    engine.set_exclusions(Arc::new(Exclusions::compile(&ExclusionConfig {
        exclude_patterns: vec!["*.log".into()],
        exclude_regex: vec![],
    })));
    write_old(root, "ok.txt", b"ok");
    write_old(root, "skip.log", b"secret");
    write_old(root, "drop.log", b"drop");
    engine.scan().unwrap();
    let (conn, peer) = loopback_pair();
    let mut pending = PendingChanges::new();
    pending
        .renames
        .push((PathBuf::from("a.log"), PathBuf::from("b.log")));
    pending
        .renames
        .push((PathBuf::from("a.txt"), PathBuf::from("b.txt")));
    pending.ready.insert(PathBuf::from("skip.log"));
    pending.ready.insert(PathBuf::from("ok.txt"));
    pending.deletes.insert(PathBuf::from("drop.log"));
    pending.deletes.insert(PathBuf::from("gone.txt"));

    flush_to_server(&engine, &conn, &mut pending, &None, &None).unwrap();

    let mut saw_rename = false;
    let mut saw_bundle = false;
    let mut saw_delete = false;
    for _ in 0..3 {
        match recv_msg(&peer) {
            Message::Rename { from, to, .. } => {
                assert_eq!(from, PathBuf::from("a.txt"));
                assert_eq!(to, PathBuf::from("b.txt"));
                saw_rename = true;
            }
            Message::Bundle(b) => {
                let paths: Vec<PathBuf> = b
                    .files
                    .iter()
                    .map(|f| f.metadata.rel_path.clone())
                    .collect();
                assert_eq!(paths, vec![PathBuf::from("ok.txt")]);
                saw_bundle = true;
            }
            Message::Delete { paths, .. } => {
                assert_eq!(paths, vec![PathBuf::from("gone.txt")]);
                saw_delete = true;
            }
            other => panic!("unexpected message after excluded flush: {other:?}"),
        }
    }
    assert!(saw_rename && saw_bundle && saw_delete);
    assert!(recv_none(&peer, Duration::from_millis(100)));
    let ledger = engine.ledger_snapshot();
    assert!(ledger.contains(Path::new("gone.txt")));
    assert!(!ledger.contains(Path::new("drop.log")));
}

#[test]
fn drain_action_journal_skips_excluded_entries() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (_client, engine) = test_client(root, "cli");
    engine.set_exclusions(Arc::new(Exclusions::compile(&ExclusionConfig {
        exclude_patterns: vec!["*.log".into()],
        exclude_regex: vec![],
    })));
    write_old(root, "ok.txt", b"hello");
    write_old(root, "skip.log", b"secret");
    engine.scan().unwrap();
    engine
        .journal()
        .upsert(PathBuf::from("skip.log"), 10, None)
        .unwrap();
    engine
        .journal()
        .upsert(PathBuf::from("ok.txt"), 11, None)
        .unwrap();
    engine
        .journal()
        .delete(PathBuf::from("gone.log"), 12)
        .unwrap();

    let mut sent: Vec<Message> = Vec::new();
    let mut send = |m: Message| -> io::Result<()> {
        sent.push(m);
        Ok(())
    };
    let mut ack = |upto: u64| -> io::Result<u64> { Ok(upto) };
    let stats = drain_action_journal(&engine, &mut send, &mut ack).unwrap();
    assert_eq!(stats.files_sent, 1);
    assert_eq!(stats.bytes_sent, 5);
    assert!(engine.journal().snapshot().is_empty());
    assert!(!sent.iter().any(|m| match m {
        Message::Delete { paths, .. } => paths.iter().any(|p| p == Path::new("gone.log")),
        Message::Rename { from, to, .. } => {
            from.to_string_lossy().contains(".log") || to.to_string_lossy().contains(".log")
        }
        Message::Bundle(b) => b
            .files
            .iter()
            .any(|f| f.metadata.rel_path == Path::new("skip.log")),
        _ => false,
    }));
    assert!(sent.iter().any(|m| match m {
        Message::Bundle(b) => b
            .files
            .iter()
            .any(|f| f.metadata.rel_path == Path::new("ok.txt")),
        _ => false,
    }));
}

#[test]
fn send_paths_to_server_veto_empty_and_success() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (mut client, engine) = test_client(root, "cli");
    let bus = MessageBus::new();
    let rx = bus.subscribe("*", 16);
    let gs = new_shared_state();
    gs.write().status = ConnectionStatus::Idle;
    let (conn, peer) = loopback_pair();

    // Vetoed by covering tombstone -> no send.
    write_old(root, "veto.txt", b"v");
    engine.scan().unwrap();
    engine.record_delete(PathBuf::from("veto.txt"), 2_000_000_000, "peer", None, None);
    send_paths_to_server(
        &engine,
        &conn,
        &Some(bus.clone()),
        &Some(gs.clone()),
        vec![PathBuf::from("veto.txt")],
    )
    .unwrap();
    assert!(recv_none(&peer, Duration::from_millis(100)));
    assert_eq!(gs.read().files_sent, 0);

    // Empty list -> immediate Ok.
    send_paths_to_server(&engine, &conn, &None, &None, vec![]).unwrap();
    assert!(recv_none(&peer, Duration::from_millis(50)));

    // Normal path -> bundle sent, GUI + bus updated.
    write_old(root, "ok.txt", b"hello");
    engine.scan().unwrap();
    send_paths_to_server(
        &engine,
        &conn,
        &Some(bus),
        &Some(gs.clone()),
        vec![PathBuf::from("ok.txt")],
    )
    .unwrap();
    let mut got_ok = false;
    for _ in 0..3 {
        match recv_msg(&peer) {
            Message::Bundle(b) => {
                if b.files
                    .iter()
                    .any(|f| f.metadata.rel_path == Path::new("ok.txt"))
                {
                    got_ok = true;
                    break;
                }
            }
            _ => {}
        }
    }
    assert!(got_ok, "expected bundle for ok.txt");
    let snap = gs.read().clone();
    assert_eq!(snap.files_sent, 1);
    assert_eq!(snap.bytes_sent, 5);
    assert_eq!(snap.status, ConnectionStatus::Syncing);
    let mut saw_stats = false;
    while let Ok(msg) = rx.try_recv() {
        if msg.topic == "filesync.incremental_stats" {
            assert_eq!(msg.payload["files_changed"], 1);
            assert_eq!(msg.payload["bytes_sent"], 5);
            saw_stats = true;
        }
    }
    assert!(saw_stats);
    client.bus = None;
}

#[test]
fn send_paths_to_server_accumulates_over_cumulative_counters() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (_client, engine) = test_client(root, "cli");
    write_old(root, "ok.txt", b"hello");
    engine.scan().unwrap();
    let gs = new_shared_state();
    {
        let mut s = gs.write();
        s.status = ConnectionStatus::Idle;
        s.files_sent = 10;
        s.bytes_sent = 1000;
        s.files_received = 4;
        s.bytes_received = 500;
        s.transfer_total = 9999;
        s.transfer_done = 1234;
    }
    let (conn, _peer) = loopback_pair();

    send_paths_to_server(
        &engine,
        &conn,
        &None,
        &Some(gs.clone()),
        vec![PathBuf::from("ok.txt")],
    )
    .unwrap();

    let snap = gs.read().clone();
    assert_eq!(snap.status, ConnectionStatus::Syncing);
    // Existing cumulative counters are preserved and incremented.
    assert_eq!(snap.files_sent, 11);
    assert_eq!(snap.bytes_sent, 1005);
    assert_eq!(snap.files_received, 4);
    assert_eq!(snap.bytes_received, 500);
    // Progress-only fields reset on Idle->Syncing, then track this batch.
    assert_eq!(snap.transfer_total, 0);
    assert_eq!(snap.transfer_done, 5);
}

#[test]
fn flush_to_server_renames_ready_stable_deletes_and_stats() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (_client, engine) = test_client(root, "cli");
    write_old(root, "ready.txt", b"ready");
    write_old(root, "stable.txt", b"stable");
    engine.scan().unwrap();
    let bus = MessageBus::new();
    let rx = bus.subscribe("*", 32);
    let gs = new_shared_state();
    gs.write().status = ConnectionStatus::Idle;
    let (conn, peer) = loopback_pair();

    let mut pending = PendingChanges::new();
    pending
        .renames
        .push((PathBuf::from("old.txt"), PathBuf::from("new.txt")));
    pending.live.push((PathBuf::from("stable.txt"), 123));
    pending.ready.insert(PathBuf::from("ready.txt"));
    pending.changes.insert(PathBuf::from("stable.txt"));
    pending.deletes.insert(PathBuf::from("gone.txt"));
    flush_to_server(
        &engine,
        &conn,
        &mut pending,
        &Some(bus.clone()),
        &Some(gs.clone()),
    )
    .unwrap();

    let mut saw_rename = false;
    let mut saw_bundle_ready = false;
    let mut saw_bundle_stable = false;
    let mut saw_delete = false;
    for _ in 0..8 {
        match recv_msg(&peer) {
            Message::Rename {
                from,
                to,
                action_ms,
            } => {
                assert_eq!(from, PathBuf::from("old.txt"));
                assert_eq!(to, PathBuf::from("new.txt"));
                assert!(action_ms > 0);
                saw_rename = true;
            }
            Message::Bundle(b) => {
                for f in &b.files {
                    if f.metadata.rel_path == Path::new("ready.txt") {
                        saw_bundle_ready = true;
                    }
                    if f.metadata.rel_path == Path::new("stable.txt") {
                        saw_bundle_stable = true;
                    }
                }
            }
            Message::Delete {
                paths,
                deleted_at_ms,
                deleter,
            } => {
                assert_eq!(paths, vec![PathBuf::from("gone.txt")]);
                assert!(deleted_at_ms > 0);
                assert_eq!(deleter, engine.node_id());
                saw_delete = true;
                break;
            }
            _ => {}
        }
    }
    assert!(saw_rename && saw_bundle_ready && saw_bundle_stable && saw_delete);

    // Pending drained; ledger has tombstone + live-action records.
    assert!(pending.ready.is_empty());
    assert!(pending.changes.is_empty());
    assert!(pending.deletes.is_empty());
    assert!(pending.renames.is_empty());
    let snap = engine.ledger_snapshot();
    assert!(snap.contains(Path::new("gone.txt")));
    assert!(snap.alive_since(Path::new("new.txt")) > 0);
    assert_eq!(snap.alive_since(Path::new("stable.txt")), 123);

    let gui = gs.read().clone();
    assert_eq!(gui.files_sent, 2);
    assert_eq!(gui.bytes_sent, 11);
    assert_eq!(gui.status, ConnectionStatus::Syncing);
    let mut topics = Vec::new();
    while let Ok(msg) = rx.try_recv() {
        topics.push(msg.topic.clone());
    }
    assert!(topics.iter().any(|t| t == "filesync.file_renamed"));
    assert!(topics.iter().any(|t| t == "filesync.incremental_stats"));

    // Empty pending flush is a no-op with no wire output.
    let mut empty = PendingChanges::new();
    flush_to_server(&engine, &conn, &mut empty, &None, &None).unwrap();
    assert!(recv_none(&peer, Duration::from_millis(100)));
}

#[test]
fn flush_to_server_burst_accumulates_cumulative_counters() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (_client, engine) = test_client(root, "cli");
    write_old(root, "ready.txt", b"ready");
    write_old(root, "stable.txt", b"stable");
    engine.scan().unwrap();
    let gs = new_shared_state();
    {
        let mut s = gs.write();
        s.status = ConnectionStatus::Idle;
        s.files_sent = 7;
        s.bytes_sent = 700;
        s.files_received = 2;
        s.bytes_received = 200;
        s.transfer_total = 100;
        s.transfer_done = 90;
    }
    let (conn, _peer) = loopback_pair();
    let mut pending = PendingChanges::new();
    pending
        .renames
        .push((PathBuf::from("old.txt"), PathBuf::from("new.txt")));
    pending.live.push((PathBuf::from("stable.txt"), 123));
    pending.ready.insert(PathBuf::from("ready.txt"));
    pending.changes.insert(PathBuf::from("stable.txt"));
    pending.deletes.insert(PathBuf::from("gone.txt"));

    flush_to_server(&engine, &conn, &mut pending, &None, &Some(gs.clone())).unwrap();

    let snap = gs.read().clone();
    assert_eq!(snap.status, ConnectionStatus::Syncing);
    assert_eq!(snap.files_sent, 9, "7 + ready + stable");
    assert_eq!(snap.bytes_sent, 711, "700 + 5 + 6");
    assert_eq!(snap.files_received, 2);
    assert_eq!(snap.bytes_received, 200);
    assert_eq!(snap.transfer_total, 0);
    assert_eq!(snap.transfer_done, 11, "5 + 6 bytes in this batch");
}

#[test]
fn apply_access_changed_live_narrow_and_regrant() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let (_client, engine) = test_client(root, "cli");
    let status: SharedClientStatus =
        Arc::new(parking_lot::RwLock::new(ClientStatusInfo::default()));
    write_old(root, "m.txt", b"m");
    engine.scan().unwrap();
    write_old(root, "d.txt", b"d");
    engine.record_delete(PathBuf::from("dead.txt"), 1, "peer", None, None);
    engine.journal().upsert(PathBuf::from("j.txt"), 2, None).unwrap();
    engine
        .journal()
        .rename(PathBuf::from("r1"), PathBuf::from("r2"), 3)
        .unwrap();

    apply_access_changed_live(&engine, &status, vec![("".into(), Role::Viewer)]);
    assert!(status.read().read_only);
    assert_eq!(status.read().status, ClientShareStatus::ReadOnly);

    apply_access_changed_live(&engine, &status, vec![]);
    assert!(status.read().detached);
    assert_eq!(status.read().status, ClientShareStatus::Detached);
    assert!(engine.get_manifest().files.is_empty());
    assert!(engine.journal().is_empty());
    assert!(root.join("m.txt").exists());
    assert!(root.join("d.txt").exists());

    apply_access_changed_live(&engine, &status, vec![("".into(), Role::Editor)]);
    assert!(engine.policy().is_full());
    let snap = engine.journal().snapshot();
    assert!(snap.iter().any(|e| e.path == Path::new("m.txt")));
    assert!(snap.iter().any(|e| e.path == Path::new("d.txt")));
    assert_eq!(status.read().status, ClientShareStatus::Detached);

    // Special status preserved.
    status.write().status = ClientShareStatus::Revoked;
    apply_access_changed_live(&engine, &status, vec![("".into(), Role::Viewer)]);
    assert_eq!(status.read().status, ClientShareStatus::Revoked);
    // WaitingAdmin preserved too.
    status.write().status = ClientShareStatus::WaitingAdmin {
        hold_id: "h".into(),
        count: 9,
    };
    apply_access_changed_live(&engine, &status, vec![]);
    assert!(matches!(
        status.read().status,
        ClientShareStatus::WaitingAdmin { .. }
    ));
}

#[test]
fn rescan_into_journal_trips_hold_and_records_changes() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let ex = Arc::new(Exclusions::compile(&ExclusionConfig::default()));
    let engine = Arc::new(SyncEngine::new_configured(
        root.to_path_buf(),
        "cli".into(),
        ex,
        crate::sync_engine::SyncEngineConfig {
            full_scan_interval_secs: Some(1),
            ..Default::default()
        },
    ));
    let status: SharedClientStatus =
        Arc::new(parking_lot::RwLock::new(ClientStatusInfo::default()));
    let tripwire = Arc::new(Mutex::new(ClientTripwireState::default()));
    let (conn, peer) = loopback_pair();

    // Seed 100 files, scan, delete 20 -> trip.
    for i in 0..100 {
        write_old(root, &format!("f{i:03}.txt"), b"x");
    }
    engine.scan().unwrap();
    let deleted: Vec<PathBuf> = (0..20)
        .map(|i| PathBuf::from(format!("f{i:03}.txt")))
        .collect();
    for p in &deleted {
        std::fs::remove_file(root.join(p)).unwrap();
    }
    let mut pending = PendingChanges::new();
    pending.last_full_scan = Instant::now() - Duration::from_secs(5);
    rescan_into_journal(&engine, &mut pending, &conn, "s1", &tripwire, &status).unwrap();
    match recv_msg(&peer) {
        Message::TripwireReport {
            client_ref,
            count,
            sample,
        } => {
            assert_eq!(client_ref, tripwire::client_ref("s1", &deleted));
            assert_eq!(count, 20);
            assert_eq!(sample.len(), 20);
        }
        other => panic!("unexpected {other:?}"),
    }
    assert_eq!(tripwire.lock().holds.len(), 1);
    assert!(matches!(
        status.read().status,
        ClientShareStatus::WaitingAdmin { .. }
    ));
    assert_eq!(
        engine
            .tombstone_paths_with_origin(TombstoneOrigin::Held)
            .len(),
        20
    );
    // Held deletes are not journalled as deletions.
    assert!(engine.journal().is_empty());

    // Non-trip rescan: one changed + one deleted path get journalled.
    let root2 = tempfile::tempdir().unwrap();
    let ex2 = Arc::new(Exclusions::compile(&ExclusionConfig::default()));
    let engine2 = Arc::new(SyncEngine::new_configured(
        root2.path().to_path_buf(),
        "cli2".into(),
        ex2,
        crate::sync_engine::SyncEngineConfig {
            full_scan_interval_secs: Some(1),
            ..Default::default()
        },
    ));
    write_old(root2.path(), "keep.txt", b"k");
    write_old(root2.path(), "gone.txt", b"g");
    engine2.scan().unwrap();
    write_old(root2.path(), "changed.txt", b"c2");
    std::fs::remove_file(root2.path().join("gone.txt")).unwrap();
    let mut pending2 = PendingChanges::new();
    pending2.last_full_scan = Instant::now() - Duration::from_secs(5);
    let (conn2, _peer2) = loopback_pair();
    let status2: SharedClientStatus =
        Arc::new(parking_lot::RwLock::new(ClientStatusInfo::default()));
    let tripwire2 = Arc::new(Mutex::new(ClientTripwireState::default()));
    rescan_into_journal(&engine2, &mut pending2, &conn2, "s1", &tripwire2, &status2).unwrap();
    let snap = engine2.journal().snapshot();
    assert!(snap.iter().any(|e| e.path == Path::new("changed.txt")));
    assert!(snap.iter().any(|e| e.path == Path::new("gone.txt")
        && matches!(e.op, crate::action_journal::JournalOp::Delete)));
    // No changes -> early Ok.
    let mut pending3 = PendingChanges::new();
    pending3.last_full_scan = Instant::now() - Duration::from_secs(5);
    rescan_into_journal(&engine2, &mut pending3, &conn2, "s1", &tripwire2, &status2).unwrap();
}

#[test]
fn stop_flag_short_circuits_session_and_run() {
    let dir = tempfile::tempdir().unwrap();
    let (client, engine) = test_client(dir.path(), "cli");
    client.shutdown();
    assert!(client.session().is_ok());
    client.run();
    assert!(engine.get_manifest().files.is_empty());
}
