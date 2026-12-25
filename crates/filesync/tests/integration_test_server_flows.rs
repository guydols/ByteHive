#![cfg(target_os = "linux")]

//! Tests for `server.rs` paths not exercised by the other
//! integration suites: handshake rejections/bind errors, tripwire report and
//! hold-resolution variants, action-drain branches, live action errors /
//! denials, chunk requests, local broadcaster branches and share lifecycle.

mod test_support;
use test_support::*;

use std::collections::HashMap;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use bytehive_core::config::FrameworkConfig;
use bytehive_core::safefs::MarkerState;
use bytehive_core::shares::{Role, ShareStore};
use bytehive_core::users::UserStore;
use bytehive_core::MessageBus;
use bytehive_filesync::app::build_client_tls_config;
use bytehive_filesync::exclusions::{ExclusionConfig, Exclusions};
use bytehive_filesync::known_hosts::{ClientStatus, KnownClients};
use bytehive_filesync::ledger::now_ms;
use bytehive_filesync::protocol::*;
use bytehive_filesync::server::Server;
use bytehive_filesync::sync_engine::{
    staging_path, ScanTripwireReport, SyncEngine, SyncEngineConfig,
};
use bytehive_filesync::transport::Connection;
use bytehive_filesync::tripwire::{sample_of, HoldDecision, HoldOrigin};
use parking_lot::{Mutex, RwLock};

fn no_ex() -> Arc<Exclusions> {
    Arc::new(Exclusions::compile(&ExclusionConfig::default()))
}

fn seed_files(root: &Path, n: usize) {
    std::fs::create_dir_all(root).unwrap();
    for i in 0..n {
        std::fs::write(root.join(format!("f{i:04}.txt")), format!("content-{i}")).unwrap();
    }
}

fn recv_matching(
    conn: &Connection,
    wait: Duration,
    mut pred: impl FnMut(&Message) -> bool,
) -> Option<Message> {
    let deadline = Instant::now() + wait;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return None;
        }
        match conn.recv_timeout(left.min(Duration::from_millis(100))) {
            Ok(m) if pred(&m) => return Some(m),
            Ok(_) => continue,
            Err(e)
                if e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(_) => return None,
        }
    }
}

fn expect_closed(conn: &Connection, what: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match conn.recv_timeout(Duration::from_millis(100)) {
            Ok(m) => panic!("expected {what}: still open, got {m:?}"),
            Err(e)
                if e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::WouldBlock =>
            {
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for connection close ({what})"
                );
            }
            Err(_) => return,
        }
    }
}

fn live_conn(srv: &TestServer, id_dir: &Path, node: &str) -> Connection {
    let conn = connect(&srv.addr, id_dir);
    hello_ok(&conn, node);
    bind(&conn, "Docs", None).unwrap();
    exchange_ledger(&conn, vec![]);
    finish_to_live(&conn, node);
    wait_until("peer live", Duration::from_secs(4), || {
        srv.server.connected_peers("s1") >= 1
    });
    conn
}

fn file_data(
    rel: &str,
    content: &[u8],
    mtime: u64,
    action_ms: Option<u64>,
) -> FileData {
    let mut meta = file_meta(rel, content, mtime);
    meta.size = content.len() as u64;
    FileData {
        metadata: meta,
        content: content.to_vec(),
        action_ms,
        base_hash: None,
    }
}

// ---------------------------------------------------------------------------
// Tripwire / hold resolution
// ---------------------------------------------------------------------------

#[test]
fn resolve_hold_errors_and_scan_report_without_removed_entries() {
    let dir = tmp_dir("hold_errors");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |_kc| {},
        None,
    );
    let engine = srv.engines["s1"].clone();

    // Resolve errors: unknown hold, wrong share, already resolved.
    assert!(srv
        .server
        .resolve_hold("s1", "missing", HoldDecision::Confirm)
        .is_err());
    let hid = {
        let holds_handle = srv.server.holds_handle();
        let mut reg = holds_handle.lock();
        let rec = reg
            .register_client_report(
                "s1",
                "fp-x",
                None,
                None,
                "cref-x",
                vec![PathBuf::from("x.txt")],
                1,
                now_ms(),
            )
            .unwrap();
        rec.hold_id
    };
    assert!(srv
        .server
        .resolve_hold("other", &hid, HoldDecision::Confirm)
        .is_err());
    assert!(srv
        .server
        .resolve_hold("s1", &hid, HoldDecision::Confirm)
        .is_ok());
    // Target device is not connected: the resolved hold is kept undelivered
    // for one replay, and resolving again is idempotent.
    assert!(srv
        .server
        .holds_handle()
        .lock()
        .get(&hid)
        .map(|h| h.is_resolved_undelivered())
        .unwrap_or(false));
    assert!(srv
        .server
        .resolve_hold("s1", &hid, HoldDecision::Confirm)
        .is_ok());

    // Scan report with deleted paths but no removed-entry metadata exercises
    // the metadata-less PathBuf conversion branch.
    let deleted: Vec<PathBuf> = (0..20)
        .map(|i| PathBuf::from(format!("d{i:02}.txt")))
        .collect();
    let report = ScanTripwireReport {
        pre_manifest_entries: 100,
        deleted_paths: deleted.clone(),
        removed_entries: Vec::new(),
    };
    let rec = srv.server.check_scan_report("s1", &report).unwrap();
    assert_eq!(rec.count, 20);
    assert_eq!(rec.origin, HoldOrigin::ServerRescan);
    assert_eq!(
        engine
            .tombstone_paths_with_origin(bytehive_filesync::ledger::TombstoneOrigin::Held)
            .len(),
        20
    );
    // Registry miss for the share returns None after the trip test.
    assert!(srv
        .server
        .check_scan_report("ghost-share", &report)
        .is_none());
}

#[test]
fn tripwire_report_ack_rejection_delivery_once_and_fresh_incident() {
    let dir = tmp_dir("report_replay");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    let (id_dir, fp) = make_identity(&dir, "id");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |kc| allow_client(kc, &fp, Some("alice")),
        None,
    );

    let conn = connect(&srv.addr, &id_dir);
    hello_ok(&conn, "alice");
    bind(&conn, "Docs", None).unwrap();
    let ledger = recv(&conn);
    assert!(matches!(ledger, Message::LedgerExchange { .. }));

    // Bad reports are rejected with ack reason and create no hold.
    let too_many: Vec<PathBuf> = (0..21)
        .map(|i| PathBuf::from(format!("p{i}.txt")))
        .collect();
    let bad_cases = vec![
        ("   ".to_string(), 5u64, vec![PathBuf::from("a.txt")], "empty"),
        ("x".repeat(129), 5, vec![], "client_ref"),
        ("ok".to_string(), 0, vec![], "count"),
        ("ok".to_string(), 25, too_many, "sample"),
    ];
    for (client_ref, count, sample, needle) in bad_cases {
        conn.send(&Message::TripwireReport {
            client_ref: client_ref.clone(),
            count,
            sample,
        })
        .unwrap();
        let ack = recv_matching(&conn, Duration::from_secs(4), |m| {
            matches!(m, Message::TripwireReportAck { client_ref: r, .. } if *r == client_ref)
        })
        .expect("rejected ack");
        match ack {
            Message::TripwireReportAck {
                hold_id, reason, ..
            } => {
                assert!(hold_id.is_none());
                assert!(reason.unwrap_or_default().to_ascii_lowercase().contains(needle));
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    assert!(srv.server.list_holds("s1").is_empty());

    // Accepted report: server generates the hold id and returns it in ack.
    conn.send(&Message::TripwireReport {
        client_ref: "cref-a".into(),
        count: 1,
        sample: vec![PathBuf::from("a.txt")],
    })
    .unwrap();
    let ack1 = recv_matching(&conn, Duration::from_secs(4), |m| {
        matches!(m, Message::TripwireReportAck { .. })
    })
    .expect("ack for accepted report");
    let id1 = match ack1 {
        Message::TripwireReportAck {
            client_ref,
            hold_id: Some(id),
            count,
            reason: None,
        } => {
            assert_eq!(client_ref, "cref-a");
            assert_eq!(count, 1);
            assert!(id.starts_with("client-rescan-"));
            id
        }
        other => panic!("unexpected {other:?}"),
    };
    assert_eq!(srv.server.list_holds("s1").len(), 1);
    // Re-report while active reuses the active server id.
    conn.send(&Message::TripwireReport {
        client_ref: "cref-a".into(),
        count: 1,
        sample: vec![PathBuf::from("a.txt")],
    })
    .unwrap();
    match recv_matching(&conn, Duration::from_secs(4), |m| {
        matches!(m, Message::TripwireReportAck { .. })
    })
    .expect("reuse ack")
    {
        Message::TripwireReportAck {
            hold_id: Some(id), ..
        } => assert_eq!(id, id1),
        other => panic!("unexpected {other:?}"),
    }

    // Resolve while the connection is still handshaking (not yet a live
    // peer): keep the resolved hold persisted for one delivery.
    srv.server
        .resolve_hold("s1", &id1, HoldDecision::Confirm)
        .unwrap();
    assert!(srv.server.list_holds("s1").is_empty());
    assert_eq!(
        srv.server
            .holds_handle()
            .lock()
            .resolved_undelivered("s1", &fp)
            .len(),
        1
    );

    // Re-report delivers the ack (server id) and the resolution once, then
    // expires the record.
    conn.send(&Message::TripwireReport {
        client_ref: "cref-a".into(),
        count: 1,
        sample: vec![PathBuf::from("a.txt")],
    })
    .unwrap();
    match recv(&conn) {
        Message::TripwireReportAck {
            client_ref,
            hold_id: Some(id),
            ..
        } => {
            assert_eq!(client_ref, "cref-a");
            assert_eq!(id, id1);
        }
        other => panic!("expected ack, got {other:?}"),
    }
    match recv_matching(&conn, Duration::from_secs(4), |m| {
        matches!(m, Message::TripwireResolved { .. })
    })
    .expect("one-time TripwireResolved")
    {
        Message::TripwireResolved {
            hold_id,
            discard,
            done,
            ..
        } => {
            assert_eq!(hold_id, id1);
            assert!(!discard);
            assert!(done);
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(srv
        .server
        .holds_handle()
        .lock()
        .resolved_undelivered("s1", &fp)
        .is_empty());

    // Once delivered/expired, a later report of the same paths is a fresh
    // incident with a new server-generated hold id.
    conn.send(&Message::TripwireReport {
        client_ref: "cref-a".into(),
        count: 1,
        sample: vec![PathBuf::from("a.txt")],
    })
    .unwrap();
    match recv_matching(&conn, Duration::from_secs(4), |m| {
        matches!(m, Message::TripwireReportAck { .. })
    })
    .expect("fresh hold ack")
    {
        Message::TripwireReportAck {
            hold_id: Some(id2),
            ..
        } => assert_ne!(id2, id1),
        other => panic!("unexpected {other:?}"),
    }
    conn.shutdown();
}

#[test]
fn inbound_hold_absorbs_delete_and_confirm_rules_and_replay() {
    let dir = tmp_dir("inbound_held_deletes");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    seed_files(&root, 120);
    let (id_dir, fp) = make_identity(&dir, "id");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |kc| allow_client(kc, &fp, Some("alice")),
        None,
    );
    let engine = srv.engines["s1"].clone();
    engine.scan().unwrap();

    let stamp = now_ms() - 10_000;
    let entries: Vec<TombstoneDto> = (0..100)
        .map(|i| tomb(&format!("f{i:04}.txt"), stamp + i as u64))
        .collect();

    let conn = connect(&srv.addr, &id_dir);
    hello_ok(&conn, "alice");
    bind(&conn, "Docs", None).unwrap();
    let _ = exchange_ledger(&conn, entries.clone());
    let hold_id = match recv(&conn) {
        Message::TripwireHold { hold_id, count } => {
            assert_eq!(count, 100);
            hold_id
        }
        other => panic!("expected TripwireHold, got {other:?}"),
    };

    // A live Delete matching a held inbound path is absorbed into the hold.
    conn.send(&Message::Delete {
        paths: vec![PathBuf::from("f0000.txt")],
        deleted_at_ms: stamp + 500_000,
        deleter: "cli".into(),
    })
    .unwrap();
    // Close the handshake so the connection becomes live.
    conn.send(&Message::ManifestExchange(Manifest {
        files: HashMap::new(),
        node_id: "alice".into(),
    }))
    .unwrap();
    loop {
        match recv(&conn) {
            Message::SyncComplete => break,
            Message::ManifestExchange(_)
            | Message::Bundle(_)
            | Message::PermissionDenied { .. }
            | Message::TripwireResolved { .. }
            | Message::TripwireHold { .. } => {}
            other => panic!("unexpected initial sync frame: {other:?}"),
        }
    }
    conn.send(&Message::SyncComplete).unwrap();
    wait_until("peer live", Duration::from_secs(4), || {
        srv.server.connected_peers("s1") >= 1
    });
    assert!(
        root.join("f0000.txt").exists(),
        "absorbed delete must not be applied before confirm"
    );
    let held = srv
        .server
        .holds_handle()
        .lock()
        .get(&hold_id)
        .unwrap()
        .held_deletes
        .clone();
    assert_eq!(held.len(), 1);

    // Confirm applies held deletes plus remaining paths and clears held data.
    // The live peer receives the resolution once; the record expires.
    let resolved = srv
        .server
        .resolve_hold("s1", &hold_id, HoldDecision::Confirm)
        .unwrap();
    wait_until("held deletes applied", Duration::from_secs(5), || {
        !root.join("f0000.txt").exists() && !root.join("f0099.txt").exists()
    });
    assert!(resolved.ledger_entries.is_empty());
    assert!(resolved.held_deletes.is_empty());
    assert!(srv
        .server
        .holds_handle()
        .lock()
        .get(&hold_id)
        .is_none());
    let resolved_frame = recv_matching(&conn, Duration::from_secs(4), |m| {
        matches!(m, Message::TripwireResolved { .. })
    })
    .expect("confirm delivered TripwireResolved");
    match resolved_frame {
        Message::TripwireResolved {
            hold_id: hid,
            discard,
            done,
            ..
        } => {
            assert_eq!(hid, hold_id);
            assert!(!discard);
            assert!(done);
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(srv.server.list_holds("s1").is_empty());
    conn.shutdown();

    // Once the old resolution was delivered/removed, reconnecting with the
    // same paths is a new incident: a fresh server-generated hold is opened
    // instead of replaying the old Confirm forever.
    let newer: Vec<TombstoneDto> = entries
        .iter()
        .map(|e| TombstoneDto {
            deleted_at_ms: e.deleted_at_ms + 1_000_000,
            ..e.clone()
        })
        .collect();
    let conn2 = connect(&srv.addr, &id_dir);
    hello_ok(&conn2, "alice2");
    bind(&conn2, "Docs", None).unwrap();
    let _ = exchange_ledger(&conn2, newer);
    match recv_matching(&conn2, Duration::from_secs(4), |m| {
        matches!(m, Message::TripwireHold { .. })
    })
    .expect("fresh hold after old resolution expired")
    {
        Message::TripwireHold { hold_id: hid2, count } => {
            assert_ne!(hid2, hold_id);
            assert_eq!(count, 100);
        }
        other => panic!("unexpected {other:?}"),
    }
    conn2.shutdown();
}

#[test]
fn server_rescan_confirm_broadcast_without_engine_and_resolved_replay_to_live() {
    let dir = tmp_dir("rescan_no_engine");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |_kc| {},
        None,
    );

    // Server-rescan hold confirmation with the share engine removed exercises
    // the no-engine broadcast fallback.
    let hid = {
        let holds_handle3 = srv.server.holds_handle();
        let mut reg = holds_handle3.lock();
        reg.register_server_hold(
            "s1",
            vec![PathBuf::from("gone.txt")],
            1,
            sample_of(&[PathBuf::from("gone.txt")]),
            now_ms(),
        )
        .hold_id
    };
    srv.server.registry().write().remove("s1");
    srv.server
        .resolve_hold("s1", &hid, HoldDecision::Confirm)
        .unwrap();
    assert!(srv.server.list_holds("s1").is_empty());

    // Fresh server: a resolved-undelivered hold is delivered once when its
    // matching device becomes live, then expires.
    let dir2 = tmp_dir("resolved_live_replay");
    let root2 = make_share_root(&dir2, "root", "s1", MarkerState::Bound);
    let (id_dir, fp) = make_identity(&dir2, "id");
    let srv2 = start_server(
        &dir2,
        vec![share_def("s1", "Docs", &root2)],
        vec![grant("s1", "alice", "editor", "")],
        |kc| allow_client(kc, &fp, Some("alice")),
        None,
    );
    let replay_id = {
        let holds_handle4 = srv2.server.holds_handle();
        let mut reg = holds_handle4.lock();
        let rec = reg
            .register_client_report(
                "s1",
                &fp,
                Some("node".into()),
                Some("alice".into()),
                "cref-replay",
                vec![PathBuf::from("z.txt")],
                1,
                now_ms(),
            )
            .unwrap();
        rec.hold_id
    };
    // No peer connected yet: resolution stays pending for one delivery.
    srv2.server
        .resolve_hold("s1", &replay_id, HoldDecision::Confirm)
        .unwrap();
    assert!(srv2.server.list_holds("s1").is_empty());

    let conn = connect(&srv2.addr, &id_dir);
    hello_ok(&conn, "alice");
    bind(&conn, "Docs", None).unwrap();
    exchange_ledger(&conn, vec![]);
    finish_to_live(&conn, "alice");
    let replayed = recv_matching(&conn, Duration::from_secs(4), |m| {
        matches!(m, Message::TripwireResolved { .. })
    })
    .expect("live replay TripwireResolved");
    match replayed {
        Message::TripwireResolved { hold_id, .. } => assert_eq!(hold_id, replay_id),
        other => panic!("unexpected {other:?}"),
    }
    assert!(srv2
        .server
        .holds_handle()
        .lock()
        .resolved_undelivered("s1", &fp)
        .is_empty());
    // A second connection does not receive the already-delivered resolution.
    let conn2 = connect(&srv2.addr, &id_dir);
    hello_ok(&conn2, "alice2");
    bind(&conn2, "Docs", None).unwrap();
    exchange_ledger(&conn2, vec![]);
    let seen = finish_to_live(&conn2, "alice2");
    assert!(!seen
        .iter()
        .any(|m| matches!(m, Message::TripwireResolved { .. })));
    conn.shutdown();
    conn2.shutdown();
}

// ---------------------------------------------------------------------------
// Handshake / bind / approval edge cases
// ---------------------------------------------------------------------------

#[test]
fn approval_pending_rejected_non_hello_and_version_mismatch() {
    let dir = tmp_dir("approval_edges");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    let (id_pending, fp_pending) = make_identity(&dir, "pending");
    let (id_rej, fp_rej) = make_identity(&dir, "rejected");
    let (id_ver, fp_ver) = make_identity(&dir, "version");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |kc| {
            kc.upsert_pending("rejnode", &fp_rej, "127.0.0.1:1");
            kc.set_status(&fp_rej, ClientStatus::Rejected);
            allow_client(kc, &fp_ver, Some("alice"));
        },
        None,
    );
    let events = srv.bus.subscribe("security.known_client.*", 16);

    // First unknown client -> ApprovalPending (new pending) and close.
    let c1 = connect(&srv.addr, &id_pending);
    c1.send(&Message::Hello {
        node_id: "pending-1".into(),
        protocol_version: PROTOCOL_VERSION,
        credential: None,
    })
    .unwrap();
    match recv(&c1) {
        Message::ApprovalPending { fingerprint } => assert_eq!(fingerprint, fp_pending),
        other => panic!("expected ApprovalPending, got {other:?}"),
    }
    expect_closed(&c1, "new pending client");
    c1.shutdown();

    // Second connection from same pending fingerprint (is_new = false).
    let c2 = connect(&srv.addr, &id_pending);
    c2.send(&Message::Hello {
        node_id: "pending-1".into(),
        protocol_version: PROTOCOL_VERSION,
        credential: None,
    })
    .unwrap();
    match recv(&c2) {
        Message::ApprovalPending { fingerprint } => assert_eq!(fingerprint, fp_pending),
        other => panic!("expected ApprovalPending, got {other:?}"),
    }
    expect_closed(&c2, "existing pending client");
    c2.shutdown();

    // Rejected client.
    let c3 = connect(&srv.addr, &id_rej);
    c3.send(&Message::Hello {
        node_id: "rejnode".into(),
        protocol_version: PROTOCOL_VERSION,
        credential: None,
    })
    .unwrap();
    match recv(&c3) {
        Message::Rejected { code, reason } => {
            assert_eq!(code, RejectCode::Forbidden);
            assert!(reason.contains("rejected"));
        }
        other => panic!("expected Rejected, got {other:?}"),
    }
    expect_closed(&c3, "rejected client");
    c3.shutdown();

    // Non-Hello first message: rejected/closed without a reply.
    let c4 = connect(&srv.addr, &id_pending);
    c4.send(&Message::ShareListRequest).unwrap();
    expect_closed(&c4, "non-Hello first message");
    c4.shutdown();

    // Protocol version mismatch.
    let c5 = connect(&srv.addr, &id_ver);
    c5.send(&Message::Hello {
        node_id: "ver".into(),
        protocol_version: PROTOCOL_VERSION + 1,
        credential: None,
    })
    .unwrap();
    match recv(&c5) {
        Message::Rejected { code, reason } => {
            assert_eq!(code, RejectCode::VersionMismatch);
            assert!(reason.contains("version mismatch"));
        }
        other => panic!("expected Rejected, got {other:?}"),
    }
    c5.shutdown();

    // Only the first unknown client emitted a canonical pending event.
    let events: Vec<_> = std::iter::from_fn(|| events.try_recv().ok()).collect();
    assert_eq!(events.len(), 1, "events: {events:?}");
    let ev = &events[0];
    assert_eq!(ev.source, "filesync");
    assert_eq!(ev.topic, "security.known_client.pending");
    assert_eq!(ev.payload["fingerprint"], fp_pending);
    assert_eq!(ev.payload["node_id"], "pending-1");
    assert_eq!(ev.payload["label"], "");
    assert!(ev.payload["addr"].as_str().is_some_and(|a| !a.is_empty()));
    assert!(ev.payload["requested_user"].is_null());
    assert!(ev.payload["actor"].is_null());
}

#[test]
fn bind_edges_prebind_and_already_bound_rejections() {
    let dir = tmp_dir("bind_edges");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    let (id_alice, fp_alice) = make_identity(&dir, "alice");
    let (id_bob, fp_bob) = make_identity(&dir, "bob");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |kc| {
            allow_client(kc, &fp_alice, Some("alice"));
            allow_client(kc, &fp_bob, None);
        },
        None,
    );

    // Client without bound user cannot bind.
    let bob = connect(&srv.addr, &id_bob);
    hello_ok(&bob, "bob");
    match bind(&bob, "Docs", None).unwrap_err() {
        Message::Rejected { code, reason } => {
            assert_eq!(code, RejectCode::Forbidden);
            assert!(reason.contains("not bound"));
        }
        other => panic!("unexpected {other:?}"),
    }
    bob.shutdown();

    // Unknown share -> Rejected Unknown.
    let c = connect(&srv.addr, &id_alice);
    hello_ok(&c, "alice");
    match bind(&c, "Missing", None).unwrap_err() {
        Message::Rejected { code, .. } => assert_eq!(code, RejectCode::Unknown),
        other => panic!("unexpected {other:?}"),
    }
    c.shutdown();

    // Whitespace-only share_id falls back to share_name.
    let c = connect(&srv.addr, &id_alice);
    hello_ok(&c, "alice");
    let (sid, _) = bind(&c, "Docs", Some("   ")).unwrap();
    assert_eq!(sid, "s1");
    c.shutdown();

    // Pre-bind unexpected message.
    let c = connect(&srv.addr, &id_alice);
    hello_ok(&c, "alice");
    c.send(&Message::SyncComplete).unwrap();
    match recv(&c) {
        Message::Rejected { code, reason } => {
            assert_eq!(code, RejectCode::Other);
            assert!(reason.contains("expected ShareBind"));
        }
        other => panic!("expected Rejected, got {other:?}"),
    }
    expect_closed(&c, "pre-bind unexpected");
    c.shutdown();

    // During ledger exchange: ShareBind and ShareListRequest are rejected.
    for already in ["bind", "list"] {
        let c = connect(&srv.addr, &id_alice);
        hello_ok(&c, "alice");
        bind(&c, "Docs", None).unwrap();
        assert!(matches!(recv(&c), Message::LedgerExchange { .. }));
        if already == "bind" {
            c.send(&Message::ShareBind {
                share_name: "Docs".into(),
                share_id: None,
            })
            .unwrap();
        } else {
            c.send(&Message::ShareListRequest).unwrap();
        }
        match recv(&c) {
            Message::Rejected { code, reason } => {
                assert_eq!(code, RejectCode::Other);
                assert!(reason.contains("already bound"));
            }
            other => panic!("expected Rejected, got {other:?}"),
        }
        expect_closed(&c, "already bound during ledger");
        c.shutdown();
    }

    // Unexpected message during ledger exchange: no reply, closes.
    let c = connect(&srv.addr, &id_alice);
    hello_ok(&c, "alice");
    bind(&c, "Docs", None).unwrap();
    assert!(matches!(recv(&c), Message::LedgerExchange { .. }));
    c.send(&Message::SyncComplete).unwrap();
    expect_closed(&c, "unexpected ledger message");
    c.shutdown();
}

#[test]
fn bind_offline_when_no_engine_or_bad_marker() {
    let dir = tmp_dir("bind_offline");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    let (id_dir, fp) = make_identity(&dir, "id");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |kc| allow_client(kc, &fp, Some("alice")),
        None,
    );
    srv.server.registry().write().remove("s1");
    let c = connect(&srv.addr, &id_dir);
    hello_ok(&c, "alice");
    match bind(&c, "Docs", None).unwrap_err() {
        Message::Rejected { code, reason } => {
            assert_eq!(code, RejectCode::Offline);
            assert!(reason.contains("no engine"));
        }
        other => panic!("unexpected {other:?}"),
    }
    c.shutdown();

    // Binding marker => engine check_marker fails => Offline.
    let dir2 = tmp_dir("bind_bad_marker");
    let root2 = make_share_root(&dir2, "root", "s1", MarkerState::Binding);
    let (id2, fp2) = make_identity(&dir2, "id");
    let srv2 = start_server(
        &dir2,
        vec![share_def("s1", "Docs", &root2)],
        vec![grant("s1", "alice", "editor", "")],
        |kc| allow_client(kc, &fp2, Some("alice")),
        None,
    );
    let c2 = connect(&srv2.addr, &id2);
    hello_ok(&c2, "alice");
    match bind(&c2, "Docs", None).unwrap_err() {
        Message::Rejected { code, reason } => {
            assert_eq!(code, RejectCode::Offline);
            assert!(reason.contains("offline"));
        }
        other => panic!("unexpected {other:?}"),
    }
    c2.shutdown();
}

fn server_tls_without_client_auth() -> Arc<rustls::ServerConfig> {
    use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P384_SHA384};
    let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let params = CertificateParams::new(vec!["filesync.local".to_string()]).unwrap();
    let cert = params.self_signed(&key_pair).unwrap();
    let cert_der = rustls::pki_types::CertificateDer::from(cert.der().to_vec());
    let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(key_pair.serialize_der());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der.into())
        .unwrap();
    Arc::new(config)
}

#[test]
fn missing_client_certificate_is_rejected() {
    let dir = tmp_dir("no_client_cert");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    let shares = ShareStore::from_config(
        &FrameworkConfig {
            shares: vec![share_def("s1", "Docs", &root)],
            ..Default::default()
        },
        None,
    );
    let engine = Arc::new(SyncEngine::new(root.clone(), "srv".into(), no_ex()));
    engine.set_expected_share_id("s1");
    let mut map = HashMap::new();
    map.insert("s1".to_string(), engine);
    let registry = Arc::new(RwLock::new(map));
    let known = Arc::new(Mutex::new(KnownClients::load_from_config(
        dir.join("known_clients.toml"),
    )));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
    let server = Arc::new(Server::new(
        registry,
        shares,
        UserStore::empty(),
        "srv".into(),
        addr.clone(),
        MessageBus::new(),
        known,
        server_tls_without_client_auth(),
    ));
    let srv = server.clone();
    let handle = thread::spawn(move || {
        let _ = srv.run_with_listener(listener);
    });

    let (id_dir, _fp) = make_identity(&dir, "id");
    let tls = build_client_tls_config(&id_dir).unwrap();
    let stream = TcpStream::connect(&addr).unwrap();
    let server_name = rustls::pki_types::ServerName::try_from("filesync.local")
        .unwrap()
        .to_owned();
    let conn = Connection::new_client(stream, tls, server_name).unwrap();
    match recv(&conn) {
        Message::Rejected { code, reason } => {
            assert_eq!(code, RejectCode::Forbidden);
            assert!(reason.contains("no client certificate"));
        }
        other => panic!("expected Rejected, got {other:?}"),
    }
    conn.shutdown();
    server.shutdown();
    let _ = handle.join();
}

// ---------------------------------------------------------------------------
// Initial sync, action drain and chunk requests
// ---------------------------------------------------------------------------

#[test]
fn initial_sync_chunk_requests_unexpected_and_already_bound() {
    let dir = tmp_dir("initial_sync");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    std::fs::create_dir_all(root.join("allowed")).unwrap();
    let content = b"chunk-request-content";
    std::fs::write(root.join("allowed/ok.txt"), content).unwrap();
    std::fs::write(root.join("secret.txt"), b"secret").unwrap();
    let (id_dir, fp) = make_identity(&dir, "id");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "allowed")],
        |kc| allow_client(kc, &fp, Some("alice")),
        None,
    );

    // Complete handshake up to server SyncComplete but stay in initial phase.
    let conn = connect(&srv.addr, &id_dir);
    hello_ok(&conn, "alice");
    bind(&conn, "Docs", None).unwrap();
    exchange_ledger(&conn, vec![]);
    conn.send(&Message::ManifestExchange(Manifest {
        files: HashMap::new(),
        node_id: "alice".into(),
    }))
    .unwrap();
    loop {
        match recv(&conn) {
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
            other => panic!("unexpected initial frame: {other:?}"),
        }
    }
    // Visible + listed chunk succeeds; unlisted/non-visible paths rejected.
    conn.send(&Message::RequestChunks {
        path: PathBuf::from("allowed/ok.txt"),
        chunk_indices: vec![0, 1],
    })
    .unwrap();
    conn.send(&Message::RequestChunks {
        path: PathBuf::from("allowed/missing.txt"),
        chunk_indices: vec![0],
    })
    .unwrap();
    conn.send(&Message::RequestChunks {
        path: PathBuf::from("secret.txt"),
        chunk_indices: vec![0],
    })
    .unwrap();
    conn.send(&Message::RequestChunks {
        path: PathBuf::from("../escape.txt"),
        chunk_indices: vec![0],
    })
    .unwrap();
    let chunk = recv_matching(&conn, Duration::from_secs(4), |m| {
        matches!(m, Message::LargeFileChunk { .. })
    })
    .expect("chunk response");
    match chunk {
        Message::LargeFileChunk {
            path,
            chunk_index,
            data,
        } => {
            assert_eq!(path, PathBuf::from("allowed/ok.txt"));
            assert_eq!(chunk_index, 0);
            assert_eq!(data, content);
        }
        other => panic!("unexpected {other:?}"),
    }
    // No chunk for index 1 (beyond EOF), missing, secret, or traversal.
    assert!(recv_matching(&conn, Duration::from_millis(250), |m| {
        matches!(m, Message::LargeFileChunk { .. })
    })
    .is_none());

    // Unexpected message during initial sync is ignored (warn), then sync ends.
    conn.send(&Message::Hello {
        node_id: "alice".into(),
        protocol_version: PROTOCOL_VERSION,
        credential: None,
    })
    .unwrap();
    conn.send(&Message::SyncComplete).unwrap();
    wait_until("peer live after initial sync", Duration::from_secs(4), || {
        srv.server.connected_peers("s1") >= 1
    });

    // During initial sync (before client SyncComplete), ShareBind is rejected.
    for already in ["bind", "list"] {
        let c = connect(&srv.addr, &id_dir);
        hello_ok(&c, "alice");
        bind(&c, "Docs", None).unwrap();
        exchange_ledger(&c, vec![]);
        c.send(&Message::ManifestExchange(Manifest {
            files: HashMap::new(),
            node_id: "alice".into(),
        }))
        .unwrap();
        loop {
            if matches!(recv(&c), Message::SyncComplete) {
                break;
            }
        }
        if already == "bind" {
            c.send(&Message::ShareBind {
                share_name: "Docs".into(),
                share_id: None,
            })
            .unwrap();
        } else {
            c.send(&Message::ShareListRequest).unwrap();
        }
        match recv(&c) {
            Message::Rejected { code, reason } => {
                assert_eq!(code, RejectCode::Other);
                assert!(reason.contains("already bound"));
            }
            other => panic!("expected Rejected, got {other:?}"),
        }
        expect_closed(&c, "already bound during initial sync");
        c.shutdown();
    }
    conn.shutdown();
}

#[test]
fn insufficient_disk_space_branches_server_and_client() {
    let dir = tmp_dir("disk_full");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    let (id_dir, fp) = make_identity(&dir, "id");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |kc| allow_client(kc, &fp, Some("alice")),
        None,
    );

    // Server-side check: huge incoming manifest requires more than available.
    let c = connect(&srv.addr, &id_dir);
    hello_ok(&c, "alice");
    bind(&c, "Docs", None).unwrap();
    exchange_ledger(&c, vec![]);
    let mut huge = file_meta("huge.bin", b"", 1_000);
    huge.size = 1u64 << 60;
    let mut files = HashMap::new();
    files.insert(PathBuf::from("huge.bin"), huge);
    c.send(&Message::ManifestExchange(Manifest {
        files,
        node_id: "alice".into(),
    }))
    .unwrap();
    match recv_matching(&c, Duration::from_secs(4), |m| {
        matches!(m, Message::InsufficientDiskSpace { .. })
    })
    .expect("InsufficientDiskSpace") {
        Message::InsufficientDiskSpace {
            required_bytes, ..
        } => assert_eq!(required_bytes, 1u64 << 60),
        _ => unreachable!(),
    }
    expect_closed(&c, "server insufficient disk space");
    c.shutdown();

    // Client reports insufficient disk space during action drain.
    let c = connect(&srv.addr, &id_dir);
    hello_ok(&c, "alice");
    bind(&c, "Docs", None).unwrap();
    exchange_ledger(&c, vec![]);
    c.send(&Message::InsufficientDiskSpace {
        available_bytes: 1,
        required_bytes: 2,
    })
    .unwrap();
    expect_closed(&c, "drain insufficient disk space");
    c.shutdown();

    // Client reports insufficient disk space during initial-sync recv loop.
    let c = connect(&srv.addr, &id_dir);
    hello_ok(&c, "alice");
    bind(&c, "Docs", None).unwrap();
    exchange_ledger(&c, vec![]);
    c.send(&Message::ManifestExchange(Manifest {
        files: HashMap::new(),
        node_id: "alice".into(),
    }))
    .unwrap();
    loop {
        if matches!(recv(&c), Message::SyncComplete) {
            break;
        }
    }
    c.send(&Message::InsufficientDiskSpace {
        available_bytes: 3,
        required_bytes: 4,
    })
    .unwrap();
    expect_closed(&c, "initial-sync insufficient disk space");
    c.shutdown();

    // Live-phase client reports insufficient disk space: server disconnects.
    let c = live_conn(&srv, &id_dir, "alice");
    c.send(&Message::InsufficientDiskSpace {
        available_bytes: 5,
        required_bytes: 6,
    })
    .unwrap();
    wait_until("peer removed after disk-space report", Duration::from_secs(5), || {
        srv.server.connected_peers("s1") == 0
    });
    c.shutdown();
}

#[test]
fn action_drain_partial_ack_tripwire_ignored_and_unexpected() {
    let dir = tmp_dir("drain_edges");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
        let outside = dir.join("outside.txt");
    std::fs::write(&outside, b"outside").unwrap();
    std::os::unix::fs::symlink(&outside, root.join("symlink.txt")).unwrap();
    let (id_dir, fp) = make_identity(&dir, "id");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |kc| allow_client(kc, &fp, Some("alice")),
        None,
    );

    let conn = connect(&srv.addr, &id_dir);
    hello_ok(&conn, "alice");
    bind(&conn, "Docs", None).unwrap();
    exchange_ledger(&conn, vec![]);

    // Successful bundle then acked batch.
    let now = now_ms();
    conn.send(&Message::Bundle(FileBundle {
        files: vec![file_data("bundle.txt", b"hello", now, Some(now))],
        bundle_id: 1,
    }))
    .unwrap();
    conn.send(&Message::ActionBatchEnd { upto_seq: 2 }).unwrap();
    match recv(&conn) {
        Message::ActionBatchAck { upto_seq } => assert_eq!(upto_seq, 2),
        other => panic!("expected ack 2, got {other:?}"),
    }

    // Symlink target is ignored and does not fail the batch.
    conn.send(&Message::Bundle(FileBundle {
        files: vec![file_data("symlink.txt", b"bad", now, Some(now))],
        bundle_id: 2,
    }))
    .unwrap();
    conn.send(&Message::ActionBatchEnd { upto_seq: 5 }).unwrap();
    match recv(&conn) {
        Message::ActionBatchAck { upto_seq } => assert_eq!(upto_seq, 5),
        other => panic!("expected ack 5, got {other:?}"),
    }

    // Tripwire report and ignored frames during drain.
    conn.send(&Message::TripwireReport {
        client_ref: "drain-hold".into(),
        count: 1,
        sample: vec![PathBuf::from("x")],
    })
    .unwrap();
    conn.send(&Message::PermissionDenied {
        reason: "x".into(),
        paths: vec![],
    })
    .unwrap();
    conn.send(&Message::AccessChanged { regions: vec![] }).unwrap();
    conn.send(&Message::AccessRevoked { reason: "x".into() })
        .unwrap();
    conn.send(&Message::Hello {
        node_id: "alice".into(),
        protocol_version: PROTOCOL_VERSION,
        credential: None,
    })
    .unwrap();

    conn.send(&Message::ManifestExchange(Manifest {
        files: HashMap::new(),
        node_id: "alice".into(),
    }))
    .unwrap();
    loop {
        match recv(&conn) {
            Message::SyncComplete => break,
            Message::ManifestExchange(_)
            | Message::Bundle(_)
            | Message::PermissionDenied { .. }
            | Message::TripwireResolved { .. }
            | Message::TripwireHold { .. }
            | Message::TripwireReportAck { .. } => {}
            other => panic!("unexpected initial sync frame: {other:?}"),
        }
    }
    assert!(std::fs::read(root.join("bundle.txt")).unwrap() == b"hello");
    assert!(srv
        .server
        .list_holds("s1")
        .iter()
        .any(|h| h.client_ref.as_deref() == Some("drain-hold")));
    conn.shutdown();
}

#[test]
fn action_drain_already_bound_during_drain() {
    let dir = tmp_dir("drain_already_bound");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    let (id_dir, fp) = make_identity(&dir, "id");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |kc| allow_client(kc, &fp, Some("alice")),
        None,
    );
    for already in ["bind", "list"] {
        let c = connect(&srv.addr, &id_dir);
        hello_ok(&c, "alice");
        bind(&c, "Docs", None).unwrap();
        exchange_ledger(&c, vec![]);
        if already == "bind" {
            c.send(&Message::ShareBind {
                share_name: "Docs".into(),
                share_id: None,
            })
            .unwrap();
        } else {
            c.send(&Message::ShareListRequest).unwrap();
        }
        match recv(&c) {
            Message::Rejected { code, reason } => {
                assert_eq!(code, RejectCode::Other);
                assert!(reason.contains("already bound"));
            }
            other => panic!("expected Rejected, got {other:?}"),
        }
        expect_closed(&c, "already bound during drain");
        c.shutdown();
    }
}

// ---------------------------------------------------------------------------
// Live actions: success, failure, denials, misc messages
// ---------------------------------------------------------------------------

/// Shared setup for live editor action tests: one share rooted in a temp dir
/// with `exist.txt` and a symlink-to-outside `symlink.txt`, and one live
/// editor connection.
struct LiveEditorFixture {
    _dir: PathBuf,
    root: PathBuf,
    srv: TestServer,
    engine: Arc<SyncEngine>,
    conn: Connection,
}

impl LiveEditorFixture {
    fn new(label: &str) -> Self {
        let dir = tmp_dir(label);
        let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
        std::fs::write(root.join("exist.txt"), b"one").unwrap();
        let outside = dir.join("outside.txt");
        std::fs::write(&outside, b"outside").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("symlink.txt")).unwrap();
        let (id_dir, fp) = make_identity(&dir, "id");
        let srv = start_server(
            &dir,
            vec![share_def("s1", "Docs", &root)],
            vec![grant("s1", "alice", "editor", "")],
            |kc| allow_client(kc, &fp, Some("alice")),
            None,
        );
        let engine = srv.engines["s1"].clone();
        let conn = live_conn(&srv, &id_dir, "alice");
        LiveEditorFixture {
            _dir: dir,
            root,
            srv,
            engine,
            conn,
        }
    }
}

impl Drop for LiveEditorFixture {
    fn drop(&mut self) {
        self.conn.shutdown();
    }
}

fn expect_ack(conn: &Connection, expected: u64) {
    match recv(conn) {
        Message::ActionBatchAck { upto_seq } => assert_eq!(upto_seq, expected),
        other => panic!("expected ack {expected}, got {other:?}"),
    }
}

#[test]
fn live_editor_bundle_success_and_failure() {
    let fx = LiveEditorFixture::new("live_editor_bundle");
    let now = now_ms();

    // Bundle success.
    fx.conn
        .send(&Message::Bundle(FileBundle {
            files: vec![file_data("from_bundle.txt", b"bundle-data", now, Some(now))],
            bundle_id: 10,
        }))
        .unwrap();
    wait_until("bundle applied", Duration::from_secs(4), || {
        std::fs::read(fx.root.join("from_bundle.txt"))
            .map(|b| b == b"bundle-data")
            .unwrap_or(false)
    });

    // Symlink target is skipped, the batch still succeeds, and the link's
    // target is never overwritten.
    fx.conn
        .send(&Message::Bundle(FileBundle {
            files: vec![file_data("symlink.txt", b"bad", now, Some(now))],
            bundle_id: 11,
        }))
        .unwrap();
    fx.conn.send(&Message::ActionBatchEnd { upto_seq: 7 }).unwrap();
    expect_ack(&fx.conn, 7);
    assert_eq!(
        std::fs::read(fx.root.join("symlink.txt")).unwrap(),
        b"outside",
        "ignored bundle must not overwrite the symlink target"
    );
    assert_eq!(
        std::fs::read(fx.root.join("from_bundle.txt")).unwrap(),
        b"bundle-data",
        "successful bundle content must survive the ignored symlink entry"
    );
}

#[test]
fn live_editor_rename_success_and_failure() {
    let fx = LiveEditorFixture::new("live_editor_rename");
    let now = now_ms();

    // Rename success.
    fx.conn
        .send(&Message::Rename {
            from: PathBuf::from("exist.txt"),
            to: PathBuf::from("renamed.txt"),
            action_ms: now,
        })
        .unwrap();
    wait_until("rename applied", Duration::from_secs(4), || {
        !fx.root.join("exist.txt").exists() && fx.root.join("renamed.txt").exists()
    });
    assert_eq!(
        std::fs::read(fx.root.join("renamed.txt")).unwrap(),
        b"one",
        "rename must preserve content"
    );

    // Rename to a symlink destination is ignored; batch succeeds, source and
    // symlink target stay untouched.
    std::fs::write(fx.root.join("from_bundle.txt"), b"bundle-data").unwrap();
    fx.conn
        .send(&Message::Rename {
            from: PathBuf::from("from_bundle.txt"),
            to: PathBuf::from("symlink.txt"),
            action_ms: now,
        })
        .unwrap();
    fx.conn.send(&Message::ActionBatchEnd { upto_seq: 8 }).unwrap();
    expect_ack(&fx.conn, 8);
    assert_eq!(
        std::fs::read(fx.root.join("symlink.txt")).unwrap(),
        b"outside",
        "ignored rename must not overwrite the symlink target"
    );
    assert!(
        fx.root.join("from_bundle.txt").exists(),
        "ignored rename must leave the source in place"
    );
}

#[test]
fn live_editor_delete_success() {
    let fx = LiveEditorFixture::new("live_editor_delete");
    let now = now_ms();

    fx.conn
        .send(&Message::Delete {
            paths: vec![PathBuf::from("exist.txt")],
            deleted_at_ms: now + 5_000,
            deleter: "cli".into(),
        })
        .unwrap();
    wait_until("delete applied", Duration::from_secs(4), || {
        !fx.root.join("exist.txt").exists()
    });
    fx.conn.send(&Message::ActionBatchEnd { upto_seq: 10 }).unwrap();
    expect_ack(&fx.conn, 10);
}

#[test]
fn live_editor_large_file_success_and_live_request_chunks() {
    let fx = LiveEditorFixture::new("live_editor_large_ok");
    let now = now_ms();
    let big_content = b"hello-large-file";
    let big_hash: [u8; 32] = *blake3::hash(big_content).as_bytes();

    fx.conn
        .send(&Message::LargeFileStart {
            metadata: file_meta("big.bin", big_content, now),
            total_chunks: 1,
            action_ms: Some(now),

            base_hash: None,
        })
        .unwrap();
    fx.conn
        .send(&Message::LargeFileChunk {
            path: PathBuf::from("big.bin"),
            chunk_index: 0,
            data: big_content.to_vec(),
        })
        .unwrap();
    fx.conn
        .send(&Message::LargeFileEnd {
            path: PathBuf::from("big.bin"),
            final_hash: big_hash,
        })
        .unwrap();
    wait_until("large file committed", Duration::from_secs(4), || {
        std::fs::read(fx.root.join("big.bin"))
            .map(|b| b == big_content)
            .unwrap_or(false)
    });
    fx.conn.send(&Message::ActionBatchEnd { upto_seq: 11 }).unwrap();
    expect_ack(&fx.conn, 11);

    // Live RequestChunks serves a listed file from the live loop.
    fx.conn
        .send(&Message::RequestChunks {
            path: PathBuf::from("big.bin"),
            chunk_indices: vec![0],
        })
        .unwrap();
    match recv_matching(&fx.conn, Duration::from_secs(4), |m| {
        matches!(m, Message::LargeFileChunk { .. })
    })
    .expect("live chunk response")
    {
        Message::LargeFileChunk { path, data, .. } => {
            assert_eq!(path, PathBuf::from("big.bin"));
            assert_eq!(data, big_content);
        }
        _ => unreachable!(),
    }
}

#[test]
fn live_editor_large_file_missing_chunks_requests_retransmit() {
    let fx = LiveEditorFixture::new("live_editor_large_missing");
    let now = now_ms();
    let partial_content = b"partial";
    let partial_hash: [u8; 32] = *blake3::hash(partial_content).as_bytes();

    // Establish an ack baseline so the failing chunk's partial ack is
    // detectable (it must stay at the previously acked prefix).
    fx.conn.send(&Message::ActionBatchEnd { upto_seq: 11 }).unwrap();
    expect_ack(&fx.conn, 11);

    let mut partial_meta = file_meta("partial.bin", partial_content, now);
    partial_meta.size = FILE_CHUNK_SIZE as u64 + 1;
    fx.conn
        .send(&Message::LargeFileStart {
            metadata: partial_meta,
            total_chunks: 2,
            action_ms: Some(now),
            base_hash: None,
        })
        .unwrap();
    fx.conn
        .send(&Message::LargeFileChunk {
            path: PathBuf::from("partial.bin"),
            chunk_index: 0,
            data: partial_content.to_vec(),
        })
        .unwrap();
    fx.conn
        .send(&Message::LargeFileEnd {
            path: PathBuf::from("partial.bin"),
            final_hash: partial_hash,
        })
        .unwrap();
    match recv_matching(&fx.conn, Duration::from_secs(4), |m| {
        matches!(m, Message::RequestChunks { .. })
    })
    .expect("retransmit request")
    {
        Message::RequestChunks {
            path,
            chunk_indices,
        } => {
            assert_eq!(path, PathBuf::from("partial.bin"));
            assert_eq!(chunk_indices, vec![1]);
        }
        _ => unreachable!(),
    }
    fx.conn.send(&Message::ActionBatchEnd { upto_seq: 12 }).unwrap();
    expect_ack(&fx.conn, 11);
    fx.engine.abort_large_file(&PathBuf::from("partial.bin"));
    assert!(
        !fx.root.join("partial.bin").exists(),
        "incomplete large file must not be committed"
    );
}

#[test]
fn live_editor_large_file_hash_mismatch_rejects_commit() {
    let fx = LiveEditorFixture::new("live_editor_large_hash");
    let now = now_ms();
    let bad_content = b"abcd";

    fx.conn.send(&Message::ActionBatchEnd { upto_seq: 11 }).unwrap();
    expect_ack(&fx.conn, 11);

    fx.conn
        .send(&Message::LargeFileStart {
            metadata: file_meta("badhash.bin", bad_content, now),
            total_chunks: 1,
            action_ms: Some(now),

            base_hash: None,
        })
        .unwrap();
    fx.conn
        .send(&Message::LargeFileChunk {
            path: PathBuf::from("badhash.bin"),
            chunk_index: 0,
            data: bad_content.to_vec(),
        })
        .unwrap();
    fx.conn
        .send(&Message::LargeFileEnd {
            path: PathBuf::from("badhash.bin"),
            final_hash: [9u8; 32],
        })
        .unwrap();
    fx.conn.send(&Message::ActionBatchEnd { upto_seq: 13 }).unwrap();
    expect_ack(&fx.conn, 11);
    assert!(
        !fx.root.join("badhash.bin").exists(),
        "hash-mismatched large file must not be committed"
    );
}

#[test]
fn live_editor_large_file_start_on_symlink_ignored() {
    let fx = LiveEditorFixture::new("live_editor_large_symlink");
    let now = now_ms();

    fx.conn.send(&Message::ActionBatchEnd { upto_seq: 11 }).unwrap();
    expect_ack(&fx.conn, 11);

    fx.conn
        .send(&Message::LargeFileStart {
            metadata: file_meta("symlink.txt", b"bad", now),
            total_chunks: 1,
            action_ms: Some(now),

            base_hash: None,
        })
        .unwrap();
    fx.conn.send(&Message::ActionBatchEnd { upto_seq: 14 }).unwrap();
    expect_ack(&fx.conn, 14);
    assert_eq!(
        std::fs::read(fx.root.join("symlink.txt")).unwrap(),
        b"outside",
        "ignored large-file start must not overwrite the symlink target"
    );
}

#[test]
fn live_editor_large_file_chunk_failure_after_staging_removed() {
    let fx = LiveEditorFixture::new("live_editor_large_chunkfail");
    let now = now_ms();
    let cf_content = b"chunkfail";

    fx.conn
        .send(&Message::LargeFileStart {
            metadata: file_meta("chunkfail.bin", cf_content, now),
            total_chunks: 1,
            action_ms: Some(now),

            base_hash: None,
        })
        .unwrap();
    fx.conn.send(&Message::ActionBatchEnd { upto_seq: 15 }).unwrap();
    expect_ack(&fx.conn, 15);

    let tmp = staging_path(fx.engine.root(), Path::new("chunkfail.bin"));
    std::fs::remove_file(&tmp).unwrap();
    fx.conn
        .send(&Message::LargeFileChunk {
            path: PathBuf::from("chunkfail.bin"),
            chunk_index: 0,
            data: cf_content.to_vec(),
        })
        .unwrap();
    fx.conn.send(&Message::ActionBatchEnd { upto_seq: 16 }).unwrap();
    expect_ack(&fx.conn, 15);
    assert!(
        !fx.root.join("chunkfail.bin").exists(),
        "chunk failure must not commit a file"
    );
}

#[test]
fn live_editor_ignores_misc_messages_and_registers_tripwire_report() {
    let fx = LiveEditorFixture::new("live_editor_misc");

    // Unknown ChangeAcknowledgment, ignored messages, unexpected message.
    fx.conn
        .send(&Message::ChangeAcknowledgment {
            bundle_id: 999_999,
            sequence_numbers: vec![1],
        })
        .unwrap();
    fx.conn
        .send(&Message::PermissionDenied {
            reason: "x".into(),
            paths: vec![],
        })
        .unwrap();
    fx.conn.send(&Message::AccessChanged { regions: vec![] }).unwrap();
    fx.conn
        .send(&Message::AccessRevoked { reason: "x".into() })
        .unwrap();
    fx.conn
        .send(&Message::TripwireResolved {
            hold_id: "h".into(),
            discard: false,
            paths: vec![],
            done: true,
        })
        .unwrap();
    fx.conn
        .send(&Message::TripwireHold {
            hold_id: "h".into(),
            count: 0,
        })
        .unwrap();
    fx.conn
        .send(&Message::TripwireReport {
            client_ref: "live-hold".into(),
            count: 2,
            sample: vec![PathBuf::from("p")],
        })
        .unwrap();
    fx.conn
        .send(&Message::Hello {
            node_id: "alice".into(),
            protocol_version: PROTOCOL_VERSION,
            credential: None,
        })
        .unwrap();
    fx.conn.send(&Message::ActionBatchEnd { upto_seq: 17 }).unwrap();
    match recv(&fx.conn) {
        Message::TripwireReportAck {
            client_ref,
            hold_id: Some(_),
            count,
            reason: None,
        } => {
            assert_eq!(client_ref, "live-hold");
            assert_eq!(count, 2);
        }
        other => panic!("expected TripwireReportAck, got {other:?}"),
    }
    expect_ack(&fx.conn, 17);
    wait_until("live tripwire report registered", Duration::from_secs(4), || {
        fx.srv
            .server
            .list_holds("s1")
            .iter()
            .any(|h| h.client_ref.as_deref() == Some("live-hold"))
    });
}

#[test]
fn live_editor_invalid_frame_disconnects_peer() {
    let fx = LiveEditorFixture::new("live_editor_bad_frame");

    // Invalid frame triggers the non-disconnect error log path and closes.
    let bad_body = vec![0u8, 0, 0, 0];
    let mut bad_frame = (bad_body.len() as u32).to_be_bytes().to_vec();
    bad_frame.extend_from_slice(&bad_body);
    fx.conn.send_frame(Arc::new(bad_frame)).ok();
    wait_until("peer removed after invalid frame", Duration::from_secs(5), || {
        fx.srv.server.connected_peers("s1") == 0
    });
}

#[test]
fn live_viewer_action_denials() {
    let dir = tmp_dir("live_viewer");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    std::fs::write(root.join("file.txt"), b"content").unwrap();
    let (id_dir, fp) = make_identity(&dir, "bob");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "bob", "viewer", "")],
        |kc| allow_client(kc, &fp, Some("bob")),
        None,
    );
    let conn = live_conn(&srv, &id_dir, "bob");
    let now = now_ms();
    let meta = file_meta("new.txt", b"x", now);

    let expect_denied = |conn: &Connection, what: &str| match recv_matching(
        conn,
        Duration::from_secs(4),
        |m| matches!(m, Message::PermissionDenied { .. }),
    )
    .unwrap_or_else(|| panic!("missing PermissionDenied for {what}"))
    {
        Message::PermissionDenied { reason, paths } => {
            assert!(
                reason.contains(what),
                "reason {reason:?} should mention {what:?}"
            );
            assert!(!paths.is_empty(), "denial should list paths");
        }
        _ => unreachable!(),
    };

    conn.send(&Message::Bundle(FileBundle {
        files: vec![file_data("new.txt", b"x", now, Some(now))],
        bundle_id: 1,
    }))
    .unwrap();
    expect_denied(&conn, "editor role");

    conn.send(&Message::LargeFileStart {
        metadata: meta.clone(),
        total_chunks: 1,
        action_ms: Some(now),

        base_hash: None,
    })
    .unwrap();
    expect_denied(&conn, "editor role");

    conn.send(&Message::LargeFileChunk {
        path: PathBuf::from("new.txt"),
        chunk_index: 0,
        data: vec![1, 2, 3],
    })
    .unwrap();
    expect_denied(&conn, "editor role");

    conn.send(&Message::LargeFileEnd {
        path: PathBuf::from("new.txt"),
        final_hash: [0u8; 32],
    })
    .unwrap();
    expect_denied(&conn, "editor role");

    conn.send(&Message::Delete {
        paths: vec![PathBuf::from("file.txt")],
        deleted_at_ms: now,
        deleter: "bob".into(),
    })
    .unwrap();
    expect_denied(&conn, "delete requires editor role");

    conn.send(&Message::Rename {
        from: PathBuf::from("file.txt"),
        to: PathBuf::from("other.txt"),
        action_ms: now,
    })
    .unwrap();
    expect_denied(&conn, "rename requires editor role on both ends");

    conn.send(&Message::ShareBind {
        share_name: "Docs".into(),
        share_id: None,
    })
    .unwrap();
    match recv_matching(&conn, Duration::from_secs(4), |m| {
        matches!(m, Message::Rejected { .. })
    })
    .expect("live ShareBind rejected") {
        Message::Rejected { code, reason } => {
            assert_eq!(code, RejectCode::Other);
            assert!(reason.contains("already bound"));
        }
        _ => unreachable!(),
    }
    expect_closed(&conn, "live ShareBind closes connection");
    conn.shutdown();

    // Live ShareListRequest also rejects and closes.
    let conn2 = live_conn(&srv, &id_dir, "bob");
    conn2.send(&Message::ShareListRequest).unwrap();
    match recv_matching(&conn2, Duration::from_secs(4), |m| {
        matches!(m, Message::Rejected { .. })
    })
    .expect("live ShareListRequest rejected") {
        Message::Rejected { code, reason } => {
            assert_eq!(code, RejectCode::Other);
            assert!(reason.contains("already bound"));
        }
        _ => unreachable!(),
    }
    expect_closed(&conn2, "live ShareListRequest closes connection");
    conn2.shutdown();
}

// ---------------------------------------------------------------------------
// Handshake missed-delete push and tombstone-wins convergence
// ---------------------------------------------------------------------------

#[test]
fn handshake_pushes_missed_delete_and_tombstone_wins_over_local_copy() {
    let dir = tmp_dir("missed_delete");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    std::fs::write(root.join("keep.txt"), b"keep").unwrap();
    std::fs::write(root.join("stale.txt"), b"stale").unwrap();
    let (id_dir, fp) = make_identity(&dir, "id");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |kc| allow_client(kc, &fp, Some("alice")),
        None,
    );
    let now = now_ms();
    let entries = vec![
        tomb("keep.txt", 1),
        tomb("stale.txt", now),
        tomb("gone.txt", now),
    ];
    let conn = connect(&srv.addr, &id_dir);
    hello_ok(&conn, "alice");
    bind(&conn, "Docs", None).unwrap();
    let _ = exchange_ledger(&conn, entries);

    // Client manifest still lists gone.txt (older mtime than tombstone).
    let gone_meta = file_meta("gone.txt", b"old", 1_000);
    let mut files = HashMap::new();
    files.insert(PathBuf::from("gone.txt"), gone_meta);
    conn.send(&Message::ManifestExchange(Manifest {
        files,
        node_id: "alice".into(),
    }))
    .unwrap();

    let mut saw_delete = false;
    loop {
        match recv(&conn) {
            Message::SyncComplete => break,
            Message::Delete { paths, .. } => {
                if paths.contains(&PathBuf::from("gone.txt")) {
                    saw_delete = true;
                }
            }
            Message::ManifestExchange(_)
            | Message::Bundle(_)
            | Message::LargeFileStart { .. }
            | Message::LargeFileChunk { .. }
            | Message::LargeFileEnd { .. }
            | Message::Rename { .. }
            | Message::PermissionDenied { .. }
            | Message::AccessChanged { .. }
            | Message::TripwireHold { .. }
            | Message::TripwireResolved { .. } => {}
            other => panic!("unexpected initial frame: {other:?}"),
        }
    }
    assert!(saw_delete, "server must push missed delete for gone.txt");
    assert!(
        !root.join("stale.txt").exists(),
        "tombstone must delete stale local copy"
    );
    assert!(root.join("keep.txt").exists(), "old tombstone loses to local");
    conn.shutdown();
}

// ---------------------------------------------------------------------------
// Share lifecycle: register/unregister/recompute_access
// ---------------------------------------------------------------------------

#[test]
fn share_lifecycle_register_unregister_recompute_access() {
    let dir = tmp_dir("share_lifecycle");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    let root2 = make_share_root(&dir, "root2", "s2", MarkerState::Bound);
    let (id_alice, fp_alice) = make_identity(&dir, "alice");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |kc| allow_client(kc, &fp_alice, Some("alice")),
        None,
    );

    let conn = live_conn(&srv, &id_alice, "alice");

    // recompute_access on a share with no peers returns quietly.
    srv.server.recompute_access("unknown-share");

    // Adding a region pushes AccessChanged.
    srv.shares
        .add_grant("s1", "user", "alice", Role::Viewer, "sub")
        .unwrap();
    srv.server.recompute_access("s1");
    match recv_matching(&conn, Duration::from_secs(4), |m| {
        matches!(m, Message::AccessChanged { .. })
    })
    .expect("AccessChanged") {
        Message::AccessChanged { regions } => {
            assert!(regions.iter().any(|(p, r)| p == "sub" && *r == Role::Viewer));
        }
        _ => unreachable!(),
    }

    // Removing all grants revokes and disconnects.
    srv.shares.remove_grant("s1", "user", "alice", "sub").unwrap();
    srv.shares.remove_grant("s1", "user", "alice", "").unwrap();
    srv.server.recompute_access("s1");
    match recv_matching(&conn, Duration::from_secs(4), |m| {
        matches!(m, Message::AccessRevoked { .. })
    })
    .expect("AccessRevoked") {
        Message::AccessRevoked { reason } => assert_eq!(reason, "access revoked"),
        _ => unreachable!(),
    }
    wait_until("peer revoked", Duration::from_secs(4), || {
        srv.server.connected_peers("s1") == 0
    });

    // Re-add grant, reconnect, then unregister_share sends AccessRevoked.
    srv.shares
        .add_grant("s1", "user", "alice", Role::Editor, "")
        .unwrap();
    let conn2 = live_conn(&srv, &id_alice, "alice");
    srv.server.unregister_share("s1");
    match recv_matching(&conn2, Duration::from_secs(4), |m| {
        matches!(m, Message::AccessRevoked { .. })
    })
    .expect("unregister AccessRevoked") {
        Message::AccessRevoked { reason } => assert_eq!(reason, "share deleted"),
        _ => unreachable!(),
    }
    wait_until("peers removed on unregister", Duration::from_secs(4), || {
        srv.server.connected_peers("s1") == 0
    });
    // Unregistering a non-existent share is harmless.
    srv.server.unregister_share("does-not-exist");

    // Duplicate register_share starts runtime once (second call returns early).
    let e2 = Arc::new(SyncEngine::new(root2.clone(), "srv2".into(), no_ex()));
    e2.set_expected_share_id("s2");
    srv.server.register_share("s2", e2.clone());
    srv.server.register_share("s2", e2.clone());
    srv.server.unregister_share("s2");

    // Watcher startup failure (missing root) still leaves a runtime entry.
    let bad_root = dir.join("missing-root");
    let bad_engine = Arc::new(SyncEngine::new(bad_root, "srv3".into(), no_ex()));
    srv.server.register_share("s3", bad_engine);
    srv.server.unregister_share("s3");
}

// ---------------------------------------------------------------------------
// Local change broadcaster / flush / broadcast_paths
// ---------------------------------------------------------------------------

#[test]
fn local_broadcaster_bundle_rename_delete_big_file_and_ack() {
    let dir = tmp_dir("broadcaster");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    let (id_dir, fp) = make_identity(&dir, "id");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |kc| allow_client(kc, &fp, Some("alice")),
        None,
    );
    let conn = live_conn(&srv, &id_dir, "alice");

    // New file -> Bundle broadcast (also tracks sent bundle sequences).
    std::fs::write(root.join("new.txt"), b"new-content").unwrap();
    let bundle = match recv_matching(&conn, Duration::from_secs(8), |m| {
        matches!(m, Message::Bundle(_))
    })
    .expect("Bundle broadcast") {
        Message::Bundle(b) => b,
        _ => unreachable!(),
    };
    assert!(bundle.files.iter().any(|f| f.metadata.rel_path == PathBuf::from("new.txt")));
    let seqs: Vec<u64> = bundle
        .files
        .iter()
        .map(|f| f.metadata.change_sequence)
        .filter(|s| *s > 0)
        .collect();
    conn.send(&Message::ChangeAcknowledgment {
        bundle_id: bundle.bundle_id,
        sequence_numbers: seqs,
    })
    .unwrap();

    // Rename -> Rename broadcast.
    std::fs::rename(root.join("new.txt"), root.join("renamed.txt")).unwrap();
    match recv_matching(&conn, Duration::from_secs(8), |m| {
        matches!(m, Message::Rename { .. })
    })
    .expect("Rename broadcast") {
        Message::Rename { from, to, .. } => {
            assert_eq!(from, PathBuf::from("new.txt"));
            assert_eq!(to, PathBuf::from("renamed.txt"));
        }
        _ => unreachable!(),
    }

    // Delete -> Delete broadcast.
    std::fs::remove_file(root.join("renamed.txt")).unwrap();
    match recv_matching(&conn, Duration::from_secs(8), |m| {
        matches!(m, Message::Delete { .. })
    })
    .expect("Delete broadcast") {
        Message::Delete { paths, .. } => {
            assert!(paths.contains(&PathBuf::from("renamed.txt")));
        }
        _ => unreachable!(),
    }

    // Large local file -> LargeFileStart broadcast branch.
    let big_path = root.join("big.bin");
    std::fs::write(&big_path, vec![b'z'; (LARGE_FILE_THRESHOLD as usize) + 1024]).unwrap();
    match recv_matching(&conn, Duration::from_secs(10), |m| {
        matches!(m, Message::LargeFileStart { .. })
    })
    .expect("LargeFileStart broadcast") {
        Message::LargeFileStart { metadata, .. } => {
            assert_eq!(metadata.rel_path, PathBuf::from("big.bin"));
        }
        _ => unreachable!(),
    }
    conn.shutdown();
}

#[test]
fn broadcaster_periodic_rescan_tripwire_holds_deletes() {
    let dir = tmp_dir("broadcaster_periodic");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    seed_files(&root, 30);
    // Persist manifest cache as the pre-scan baseline.
    {
        let e = SyncEngine::new(root.clone(), "old".into(), no_ex());
        e.scan().unwrap();
    }
    for i in 0..20 {
        std::fs::remove_file(root.join(format!("f{i:04}.txt"))).unwrap();
    }
    let cfg = SyncEngineConfig {
        full_scan_interval_secs: Some(1),
        ..Default::default()
    };
    let srv = start_server_with_config(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |_kc| {},
        None,
        cfg,
    );
    wait_until("periodic rescan hold registered", Duration::from_secs(6), || {
        srv.server
            .list_holds("s1")
            .iter()
            .any(|h| h.origin == HoldOrigin::ServerRescan && h.count == 20)
    });
    // Held deletes must not be broadcast as live deletes.
    assert_eq!(
        srv.engines["s1"]
            .tombstone_paths_with_origin(bytehive_filesync::ledger::TombstoneOrigin::Held)
            .len(),
        20
    );
}
