#![cfg(target_os = "linux")]

//! Live-delete tripwire (TODO item 27): sliding delete window, LiveDelete
//! holds, action-drain ack stopping, resolution semantics, persistence and
//! ledger->window feeding.

mod test_support;
use test_support::*;

use bytehive_core::safefs::{write_marker, MarkerState, ShareMarker};
use bytehive_filesync::client::{Client, ClientShareStatus};
use bytehive_filesync::exclusions::{ExclusionConfig, Exclusions};
use bytehive_filesync::ledger::now_ms;
use bytehive_filesync::protocol::*;
use bytehive_filesync::sync_engine::SyncEngine;
use bytehive_filesync::transport::Connection;
use bytehive_filesync::tripwire::{load_share, HoldDecision, HoldOrigin};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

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
    timeout: Duration,
    mut pred: impl FnMut(&Message) -> bool,
) -> Option<Message> {
    let deadline = Instant::now() + timeout;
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
                    || e.kind() == std::io::ErrorKind::WouldBlock =>
            {
                continue
            }
            Err(_) => return None,
        }
    }
}

fn live_conn(srv: &TestServer, id_dir: &Path, node: &str) -> Connection {
    let conn = connect(&srv.addr, id_dir);
    hello_ok(&conn, node);
    bind(&conn, "Docs", None).unwrap();
    exchange_ledger(&conn, vec![]);
    finish_to_live(&conn, node);
    conn
}

fn deliver_live_delete(conn: &Connection, paths: Vec<PathBuf>, stamp: u64, deleter: &str) {
    conn.send(&Message::Delete {
        paths,
        deleted_at_ms: stamp,
        deleter: deleter.to_string(),
    })
    .unwrap();
}

#[test]
fn live_delete_burst_hold_absorb_isolate_and_confirm() {
    let dir = tmp_dir("live_burst");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    seed_files(&root, 30);
    let (id_a, fp_a) = make_identity(&dir, "a");
    let (id_b, fp_b) = make_identity(&dir, "b");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![
            grant("s1", "alice", "editor", ""),
            grant("s1", "bob", "editor", ""),
        ],
        |kc| {
            allow_client(kc, &fp_a, Some("alice"));
            allow_client(kc, &fp_b, Some("bob"));
        },
        None,
    );
    let engine = srv.engines["s1"].clone();
    engine.scan().unwrap();
    let conn_a = live_conn(&srv, &id_a, "alice");
    let conn_b = live_conn(&srv, &id_b, "bob");
    wait_until("both live peers", Duration::from_secs(4), || {
        srv.server.connected_peers("s1") >= 2
    });

    let burst: Vec<PathBuf> = (0..20)
        .map(|i| PathBuf::from(format!("f{i:04}.txt")))
        .collect();
    let stamp = now_ms();
    deliver_live_delete(&conn_a, burst.clone(), stamp, "node-a");
    let hold_id = match recv_matching(&conn_a, Duration::from_secs(4), |m| {
        matches!(m, Message::TripwireHold { .. })
    })
    .expect("TripwireHold for live delete burst")
    {
        Message::TripwireHold { hold_id, count } => {
            assert_eq!(count, 20);
            assert!(hold_id.starts_with("live-delete-"));
            hold_id
        }
        other => panic!("unexpected {other:?}"),
    };
    let hold = srv.server.list_holds("s1").into_iter().next().unwrap();
    assert_eq!(hold.hold_id, hold_id);
    assert_eq!(hold.origin, HoldOrigin::LiveDelete);
    assert_eq!(hold.count, 20);
    assert_eq!(hold.paths, burst);
    assert_eq!(hold.sample.len(), 20);
    assert_eq!(hold.fingerprint.as_deref(), Some(fp_a.as_str()));
    assert_eq!(hold.bound_user.as_deref(), Some("alice"));
    assert_eq!(hold.held_deletes.len(), 1);

    // Held deletes: server files remain and ledger has no tombstones.
    for p in &burst {
        assert!(root.join(p).exists(), "held live delete must not apply {p:?}");
    }
    let snap = engine.ledger_snapshot();
    assert!(burst.iter().all(|p| !snap.contains(p)));
    // No Delete broadcast to the other connected device.
    if let Some(m) = try_recv(&conn_b, Duration::from_millis(400)) {
        assert!(
            !matches!(m, Message::Delete { .. } | Message::TripwireHold { .. }),
            "held burst must not broadcast: {m:?}"
        );
    }

    // Subsequent delete from the same device is absorbed into the same hold.
    deliver_live_delete(
        &conn_a,
        vec![PathBuf::from("f0020.txt")],
        stamp + 1,
        "node-a",
    );
    wait_until("delete absorbed into active live hold", Duration::from_secs(4), || {
        let reg = srv.server.holds_handle();
        let reg = reg.lock();
        let Some(h) = reg.get(&hold_id) else {
            return false;
        };
        h.paths.len() == 21 && h.count == 21 && h.held_deletes.len() == 2
    });
    assert!(root.join("f0020.txt").exists());
    assert!(srv
        .server
        .list_holds("s1")
        .iter()
        .all(|h| h.hold_id == hold_id));

    // Another device is unaffected: its own delete applies normally and does
    // not touch the first device's hold.
    deliver_live_delete(
        &conn_b,
        vec![PathBuf::from("f0021.txt")],
        stamp + 2,
        "node-b",
    );
    wait_until("other device delete applied", Duration::from_secs(4), || {
        !root.join("f0021.txt").exists() && engine.ledger_snapshot().contains(Path::new("f0021.txt"))
    });
    let reg = srv.server.holds_handle();
    let h = reg.lock().get(&hold_id).cloned().unwrap();
    assert_eq!(h.paths.len(), 21);
    assert_eq!(h.held_deletes.len(), 2);

    // Confirm applies all held batches and broadcasts them to other peers.
    let resolved = srv
        .server
        .resolve_hold("s1", &hold_id, HoldDecision::Confirm)
        .unwrap();
    assert!(resolved.held_deletes.is_empty());
    for i in 0..=21 {
        let p = PathBuf::from(format!("f{i:04}.txt"));
        assert!(!root.join(&p).exists(), "confirmed delete removed {p:?}");
        assert!(engine.ledger_snapshot().contains(&p));
    }
    assert!(srv.server.list_holds("s1").is_empty());
    assert!(load_share(&root, "s1").unwrap().is_empty());
    match recv_matching(&conn_a, Duration::from_secs(4), |m| {
        matches!(m, Message::TripwireResolved { .. })
    })
    .expect("confirm resolution delivered to device")
    {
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
    // Other peer receives Delete propagation for the confirmed held batch.
    match recv_matching(&conn_b, Duration::from_secs(4), |m| {
        matches!(m, Message::Delete { .. })
    })
    .expect("confirm broadcasts Delete")
    {
        Message::Delete { paths, .. } => {
            assert!(
                paths.iter().any(|p| burst.contains(p)),
                "broadcast should include held paths, got {paths:?}"
            );
        }
        other => panic!("unexpected {other:?}"),
    }
    conn_a.shutdown();
    conn_b.shutdown();
}

#[test]
fn live_delete_discard_drops_without_applying_or_broadcasting() {
    let dir = tmp_dir("live_discard");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    seed_files(&root, 30);
    let (id_a, fp_a) = make_identity(&dir, "a");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |kc| allow_client(kc, &fp_a, Some("alice")),
        None,
    );
    let engine = srv.engines["s1"].clone();
    engine.scan().unwrap();
    let conn_a = live_conn(&srv, &id_a, "alice");
    wait_until("peer live", Duration::from_secs(4), || {
        srv.server.connected_peers("s1") >= 1
    });
    let burst: Vec<PathBuf> = (0..20)
        .map(|i| PathBuf::from(format!("f{i:04}.txt")))
        .collect();
    deliver_live_delete(&conn_a, burst.clone(), now_ms(), "node-a");
    let hold_id = match recv_matching(&conn_a, Duration::from_secs(4), |m| {
        matches!(m, Message::TripwireHold { .. })
    })
    .expect("TripwireHold")
    {
        Message::TripwireHold { hold_id, count } => {
            assert_eq!(count, 20);
            hold_id
        }
        other => panic!("unexpected {other:?}"),
    };

    srv.server
        .resolve_hold("s1", &hold_id, HoldDecision::Discard)
        .unwrap();
    match recv_matching(&conn_a, Duration::from_secs(4), |m| {
        matches!(m, Message::TripwireResolved { .. })
    })
    .expect("discard resolution delivered")
    {
        Message::TripwireResolved {
            hold_id: hid,
            discard,
            paths,
            done,
        } => {
            assert_eq!(hid, hold_id);
            assert!(discard);
            assert!(done);
            assert_eq!(paths.len(), 20);
            let mut sorted = paths.clone();
            sorted.sort();
            assert_eq!(sorted, burst);
        }
        other => panic!("unexpected {other:?}"),
    }
    for p in &burst {
        assert!(root.join(p).exists(), "discard must leave {p:?} intact");
    }
    let snap = engine.ledger_snapshot();
    assert!(burst.iter().all(|p| !snap.contains(p)));
    assert!(srv.server.list_holds("s1").is_empty());
    assert!(load_share(&root, "s1").unwrap().is_empty());
    conn_a.shutdown();
}

#[test]
fn action_drain_stops_ack_at_held_delete_path() {
    let dir = tmp_dir("drain_live_hold");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    seed_files(&root, 30);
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

    // Handshake up to the action-journal drain (client replies LedgerExchange).
    let conn = connect(&srv.addr, &id_dir);
    hello_ok(&conn, "alice");
    bind(&conn, "Docs", None).unwrap();
    exchange_ledger(&conn, vec![]);
    let stamp = now_ms();
    for i in 0..20 {
        deliver_live_delete(
            &conn,
            vec![PathBuf::from(format!("f{i:04}.txt"))],
            stamp,
            "alice",
        );
    }
    conn.send(&Message::ActionBatchEnd { upto_seq: 20 }).unwrap();
    conn.send(&Message::ManifestExchange(Manifest {
        files: std::collections::HashMap::new(),
        node_id: "alice".into(),
    }))
    .unwrap();

    let mut got_hold = None;
    let mut got_ack = None;
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline && (got_hold.is_none() || got_ack.is_none()) {
        match try_recv(&conn, Duration::from_millis(100)) {
            Some(Message::TripwireHold { hold_id, count }) => {
                got_hold = Some((hold_id, count));
            }
            Some(Message::ActionBatchAck { upto_seq }) => {
                got_ack = Some(upto_seq);
            }
            Some(_) => {}
            None => {}
        }
    }
    let (hold_id, count) = got_hold.expect("TripwireHold during drain");
    assert_eq!(count, 1);
    assert_eq!(
        got_ack.expect("ActionBatchAck"),
        0,
        "held delete must stop the journal ack prefix"
    );
    // First 19 applied before the window tripped; only the 20th is held (the
    // window is cleared and previously applied paths are not part of the hold).
    for i in 0..19 {
        assert!(!root.join(format!("f{i:04}.txt")).exists());
    }
    assert!(root.join("f0019.txt").exists());
    let hold = srv
        .server
        .holds_handle()
        .lock()
        .get(&hold_id)
        .cloned()
        .unwrap();
    assert_eq!(hold.origin, HoldOrigin::LiveDelete);
    assert_eq!(hold.paths, vec![PathBuf::from("f0019.txt")]);
    assert_eq!(hold.count, 1);
    assert_eq!(hold.sample, vec![PathBuf::from("f0019.txt")]);
    assert_eq!(hold.held_deletes.len(), 1);
    assert_eq!(hold.held_deletes[0].0, vec![PathBuf::from("f0019.txt")]);
    conn.shutdown();
}

#[test]
fn client_journal_retains_held_deletes_and_settles_after_confirm() {
    let dir = tmp_dir("client_live_journal");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    seed_files(&root, 30);
    let (id_dir, fp) = make_identity(&dir, "id");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |kc| allow_client(kc, &fp, Some("alice")),
        None,
    );
    let engine_srv = srv.engines["s1"].clone();
    engine_srv.scan().unwrap();

    let local = dir.join("local");
    std::fs::create_dir_all(&local).unwrap();
    write_marker(
        &local,
        &ShareMarker {
            share_id: "s1".into(),
            state: MarkerState::Bound,
        },
    )
    .unwrap();
    let local_engine = Arc::new(SyncEngine::new(local.clone(), "cli-live".into(), no_ex()));
    let deleted: Vec<PathBuf> = (0..20)
        .map(|i| PathBuf::from(format!("f{i:04}.txt")))
        .collect();
    let stamp = now_ms();
    for (i, p) in deleted.iter().enumerate() {
        local_engine
            .journal()
            .delete(p.clone(), stamp + i as u64)
            .unwrap();
    }
    let client = Arc::new(Client::new_standalone(
        local_engine.clone(),
        srv.addr.clone(),
        id_dir.clone(),
        None,
    ));
    client.set_share_binding("Docs", Some("s1".into()));
    let mut timing = bytehive_filesync::client::RunTiming::default();
    timing.hold_backoff = Duration::from_millis(250);
    client.set_timing(timing);
    let cli = client.clone();
    let handle = thread::spawn(move || {
        cli.run();
    });

    wait_until("live delete hold created", Duration::from_secs(8), || {
        srv.server
            .list_holds("s1")
            .iter()
            .any(|h| h.origin == HoldOrigin::LiveDelete)
    });
    let hold_id = srv.server.list_holds("s1")[0].hold_id.clone();
    // Journal entries are retained (ack stopped at held delete) across the
    // reconnect/absorb cycle while the hold remains active.
    thread::sleep(Duration::from_millis(400));
    assert_eq!(local_engine.journal().snapshot().len(), 20);
    assert!(
        !matches!(client.status().status, ClientShareStatus::Online),
        "active hold keeps client out of Online state"
    );
    // Server keeps the held path (and any unapplied ones) on disk.
    assert!(root.join("f0019.txt").exists());

    srv.server
        .resolve_hold("s1", &hold_id, HoldDecision::Confirm)
        .unwrap();
    // After confirm, the re-sent journal entries are recognized as applied
    // echoes, acknowledged, and drained.
    wait_until("journal settles after confirm", Duration::from_secs(10), || {
        local_engine.journal().snapshot().is_empty()
    });
    for p in &deleted {
        assert!(!root.join(p).exists(), "confirmed deletes removed {p:?}");
    }
    assert!(srv.server.list_holds("s1").is_empty());
    client.shutdown();
    let _ = handle.join();
}

#[test]
fn live_delete_hold_persists_across_restart_and_absorbs_then_confirms() {
    let dir = tmp_dir("live_restart");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    seed_files(&root, 30);
    let (id_dir, fp) = make_identity(&dir, "id");
    let burst: Vec<PathBuf> = (0..20)
        .map(|i| PathBuf::from(format!("f{i:04}.txt")))
        .collect();

    let srv1 = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |kc| allow_client(kc, &fp, Some("alice")),
        None,
    );
    srv1.engines["s1"].clone().scan().unwrap();
    let conn1 = live_conn(&srv1, &id_dir, "alice");
    wait_until("peer live 1", Duration::from_secs(4), || {
        srv1.server.connected_peers("s1") >= 1
    });
    deliver_live_delete(&conn1, burst.clone(), now_ms(), "node-a");
    let hold_id = match recv_matching(&conn1, Duration::from_secs(4), |m| {
        matches!(m, Message::TripwireHold { .. })
    })
    .expect("TripwireHold")
    {
        Message::TripwireHold { hold_id, count } => {
            assert_eq!(count, 20);
            hold_id
        }
        other => panic!("unexpected {other:?}"),
    };
    conn1.shutdown();
    drop(srv1);

    // Restart: active LiveDelete hold + held_deletes restored.
    let srv2 = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |kc| allow_client(kc, &fp, Some("alice")),
        None,
    );
    srv2.engines["s1"].clone().scan().unwrap();
    let restored = srv2.server.list_holds("s1");
    assert_eq!(restored.len(), 1);
    assert_eq!(restored[0].hold_id, hold_id);
    assert_eq!(restored[0].origin, HoldOrigin::LiveDelete);
    assert_eq!(restored[0].paths.len(), 20);
    assert_eq!(restored[0].held_deletes.len(), 1);

    let conn2 = connect(&srv2.addr, &id_dir);
    hello_ok(&conn2, "alice");
    bind(&conn2, "Docs", None).unwrap();
    exchange_ledger(&conn2, vec![]);
    let seen = finish_to_live(&conn2, "alice");
    assert!(
        seen.iter().any(|m| matches!(
            m,
            Message::TripwireHold { hold_id: hid, count: 20 } if hid == &hold_id
        )),
        "reconnect is notified about the restored active hold: {seen:?}"
    );
    wait_until("peer live 2", Duration::from_secs(4), || {
        srv2.server.connected_peers("s1") >= 1
    });
    deliver_live_delete(
        &conn2,
        vec![PathBuf::from("f0020.txt")],
        now_ms() + 1,
        "node-a",
    );
    wait_until("restored hold absorbs new delete", Duration::from_secs(4), || {
        let reg = srv2.server.holds_handle();
        let reg = reg.lock();
        reg.get(&hold_id)
            .map(|h| h.paths.len() == 21 && h.held_deletes.len() == 2)
            .unwrap_or(false)
    });
    assert!(root.join("f0020.txt").exists());

    srv2.server
        .resolve_hold("s1", &hold_id, HoldDecision::Confirm)
        .unwrap();
    for i in 0..=20 {
        let p = format!("f{i:04}.txt");
        assert!(!root.join(&p).exists(), "restart confirm removed {p}");
    }
    assert!(srv2.server.list_holds("s1").is_empty());
    assert!(load_share(&root, "s1").unwrap().is_empty());
    conn2.shutdown();
    drop(srv2);

    // Restart again: resolved/delivered hold stays removed.
    let srv3 = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |kc| allow_client(kc, &fp, Some("alice")),
        None,
    );
    assert!(srv3.server.list_holds("s1").is_empty());
    assert!(load_share(&root, "s1").unwrap().is_empty());
}

#[test]
fn deleting_directory_path_counts_effective_descendants_and_trips_hold() {
    let dir = tmp_dir("live_dir_effective");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    std::fs::create_dir_all(root.join("bundle")).unwrap();
    for i in 0..25 {
        std::fs::write(
            root.join(format!("bundle/f{i:04}.txt")),
            format!("content-{i}"),
        )
        .unwrap();
    }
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
    let conn = live_conn(&srv, &id_dir, "alice");
    wait_until("peer live", Duration::from_secs(4), || {
        srv.server.connected_peers("s1") >= 1
    });

    deliver_live_delete(
        &conn,
        vec![PathBuf::from("bundle")],
        now_ms(),
        "node-a",
    );
    let hold_id = match recv_matching(&conn, Duration::from_secs(4), |m| {
        matches!(m, Message::TripwireHold { .. })
    })
    .expect("TripwireHold for directory delete")
    {
        Message::TripwireHold { hold_id, count } => {
            assert!(
                count >= 25,
                "directory effective count must include manifest descendants, got {count}"
            );
            hold_id
        }
        other => panic!("unexpected {other:?}"),
    };
    let hold = srv
        .server
        .holds_handle()
        .lock()
        .get(&hold_id)
        .cloned()
        .unwrap();
    assert_eq!(hold.origin, HoldOrigin::LiveDelete);
    assert_eq!(hold.paths, vec![PathBuf::from("bundle")]);
    assert_eq!(
        hold.held_deletes[0].0,
        vec![PathBuf::from("bundle")],
        "wire paths remain original for apply"
    );
    assert!(hold.count >= 25);
    assert!(root.join("bundle/f0000.txt").exists(), "held delete not applied");
    assert!(engine.ledger_snapshot().is_empty(), "held directory not tombstoned");
    conn.shutdown();
}

#[test]
fn ledger_exchange_live_threshold_holds_large_delete_set() {
    let dir = tmp_dir("ledger_live_threshold");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    seed_files(&root, 30);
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

    // 50 deletes on a 30-file share: below the 100-entry inbound-ledger
    // floor, but above the live-delete threshold (20).
    let entries: Vec<TombstoneDto> = (0..50)
        .map(|i| tomb(&format!("f{i:04}.txt"), now_ms().saturating_sub(20_000) + i as u64))
        .collect();
    let conn = connect(&srv.addr, &id_dir);
    hello_ok(&conn, "alice");
    bind(&conn, "Docs", None).unwrap();
    let _ = exchange_ledger(&conn, entries.clone());
    let hold_id = match recv(&conn) {
        Message::TripwireHold { hold_id, count } => {
            assert_eq!(count, 50);
            hold_id
        }
        other => panic!("expected TripwireHold, got {other:?}"),
    };
    let hold = srv
        .server
        .holds_handle()
        .lock()
        .get(&hold_id)
        .cloned()
        .unwrap();
    assert_eq!(hold.origin, HoldOrigin::InboundLedger);
    assert_eq!(hold.count, 50);
    assert_eq!(hold.paths.len(), 50);
    assert_eq!(hold.ledger_entries.len(), 50);
    for i in 0..30 {
        assert!(
            root.join(format!("f{i:04}.txt")).exists(),
            "ledger deletes held before applying"
        );
    }
    let snap = engine.ledger_snapshot();
    assert!(entries.iter().all(|e| !snap.contains(&e.path)));
    assert!(load_share(&root, "s1")
        .unwrap()
        .iter()
        .any(|h| h.hold_id == hold_id && h.count == 50));
    conn.shutdown();
}

#[test]
fn resolved_inbound_hold_replay_does_not_feed_live_window() {
    let dir = tmp_dir("resolved_no_feed");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    seed_files(&root, 30);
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
    let hold_paths: Vec<PathBuf> = (0..15).map(|i| PathBuf::from(format!("f{i:04}.txt"))).collect();
    let hold_id = {
        let reg = srv.server.holds_handle();
        let mut reg = reg.lock();
        let rec = reg.register_inbound_hold(
            "s1",
            &fp,
            Some("alice-node".into()),
            Some("alice".into()),
            hold_paths.clone(),
            15,
            bytehive_filesync::tripwire::sample_of(&hold_paths),
            now_ms(),
        );
        rec.hold_id
    };
    let resolved = srv
        .server
        .resolve_hold("s1", &hold_id, HoldDecision::Discard)
        .unwrap();
    assert!(resolved.is_resolved_undelivered());

    let conn = connect(&srv.addr, &id_dir);
    hello_ok(&conn, "alice");
    bind(&conn, "Docs", None).unwrap();
    let entries: Vec<TombstoneDto> = hold_paths
        .iter()
        .enumerate()
        .map(|(i, _)| tomb(&format!("f{i:04}.txt"), now_ms().saturating_sub(30_000) + i as u64))
        .collect();
    let _ = exchange_ledger(&conn, entries);
    match recv(&conn) {
        Message::TripwireResolved {
            hold_id: hid,
            discard,
            paths,
            ..
        } => {
            assert_eq!(hid, hold_id);
            assert!(discard);
            assert_eq!(paths.len(), 15);
        }
        other => panic!("expected TripwireResolved discard, got {other:?}"),
    }
    wait_until("resolved hold delivered and expired", Duration::from_secs(4), || {
        srv.server
            .holds_handle()
            .lock()
            .resolved_undelivered("s1", &fp)
            .is_empty()
    });
    finish_to_live(&conn, "alice");
    wait_until("peer live", Duration::from_secs(4), || {
        srv.server.connected_peers("s1") >= 1
    });

    // 15 fresh live deletes stay below the threshold of 20 because the 15
    // resolved replay paths were not fed into the live window.
    let live_paths: Vec<PathBuf> = (15..30)
        .map(|i| PathBuf::from(format!("f{i:04}.txt")))
        .collect();
    deliver_live_delete(&conn, live_paths.clone(), now_ms(), "node-a");
    // The server applies deletes and records them in the live window on its
    // connection thread; wait for both states to settle before asserting.
    wait_until(
        "below-threshold live deletes applied and recorded",
        Duration::from_secs(4),
        || {
            live_paths.iter().all(|p| !root.join(p).exists())
                && srv
                    .server
                    .delete_windows_handle()
                    .lock()
                    .distinct_count("s1", &fp)
                    == 15
        },
    );
    assert!(srv.server.list_holds("s1").is_empty());
    conn.shutdown();
}

#[test]
fn ledger_delete_paths_feed_window_so_shorter_live_burst_trips() {
    let dir = tmp_dir("ledger_feed_window");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    seed_files(&root, 30);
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

    // 15 ledger tombstones (below inbound ledger threshold 100) feed the
    // transient window.
    let base = now_ms().saturating_sub(60_000);
    let ledger_entries: Vec<TombstoneDto> = (15..30)
        .map(|i| tomb(&format!("f{i:04}.txt"), base + i as u64))
        .collect();
    let conn = connect(&srv.addr, &id_dir);
    hello_ok(&conn, "alice");
    bind(&conn, "Docs", None).unwrap();
    let _ = exchange_ledger(&conn, ledger_entries);
    finish_to_live(&conn, "alice");
    wait_until("peer live", Duration::from_secs(4), || {
        srv.server.connected_peers("s1") >= 1
    });
    assert!(srv.server.list_holds("s1").is_empty());

    // Follow-up live burst of only 5 new distinct paths reaches window 20.
    let live: Vec<PathBuf> = (0..5)
        .map(|i| PathBuf::from(format!("f{i:04}.txt")))
        .collect();
    deliver_live_delete(&conn, live.clone(), now_ms(), "node-a");
    let hold = match recv_matching(&conn, Duration::from_secs(4), |m| {
        matches!(m, Message::TripwireHold { .. })
    })
    .expect("TripwireHold after ledger-fed window")
    {
        Message::TripwireHold { hold_id, count } => {
            // Only the currently held live batch is held; the 15 earlier
            // ledger-fed paths were not part of this hold.
            assert_eq!(count, 5);
            let reg = srv.server.holds_handle();
            let reg = reg.lock();
            reg.get(&hold_id).cloned().expect("hold registered")
        }
        other => panic!("unexpected {other:?}"),
    };
    assert_eq!(hold.origin, HoldOrigin::LiveDelete);
    assert_eq!(hold.paths, live);
    assert_eq!(hold.count, 5);
    assert_eq!(hold.sample, live);
    assert_eq!(hold.held_deletes.len(), 1);
    assert_eq!(hold.held_deletes[0].0, live);
    for p in &live {
        assert!(root.join(p).exists(), "live burst held, not applied: {p:?}");
        assert!(!engine.ledger_snapshot().contains(p));
    }
    conn.shutdown();
}
