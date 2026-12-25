#![cfg(target_os = "linux")]

//! Tripwire persistence, validation, cap, and one-time resolution delivery
//! regression tests (TODO items 26, 29, 30).

mod test_support;
use test_support::*;

use bytehive_core::safefs::{write_marker, MarkerState, ShareMarker};
use bytehive_filesync::exclusions::{ExclusionConfig, Exclusions};
use bytehive_filesync::ledger::{now_ms, TombstoneOrigin};
use bytehive_filesync::protocol::*;
use bytehive_filesync::sync_engine::SyncEngine;
use bytehive_filesync::transport::Connection;
use bytehive_filesync::tripwire::{
    load_share, HoldDecision, HoldOrigin, MAX_OPEN_HOLDS_PER_DEVICE,
};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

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

fn no_ex() -> Arc<Exclusions> {
    Arc::new(Exclusions::compile(&ExclusionConfig::default()))
}

fn seed_files(root: &Path, n: usize) {
    std::fs::create_dir_all(root).unwrap();
    for i in 0..n {
        std::fs::write(root.join(format!("f{i:04}.txt")), format!("content-{i}")).unwrap();
    }
}

fn recv_ack(conn: &Connection) -> Message {
    recv_matching(conn, Duration::from_secs(4), |m| {
        matches!(m, Message::TripwireReportAck { .. })
    })
    .expect("TripwireReportAck")
}

fn bind_handshake_conn(srv: &TestServer, id_dir: &Path, node: &str) -> Connection {
    let conn = connect(&srv.addr, id_dir);
    hello_ok(&conn, node);
    bind(&conn, "Docs", None).unwrap();
    match recv(&conn) {
        Message::LedgerExchange { .. } => {}
        other => panic!("expected LedgerExchange, got {other:?}"),
    }
    conn
}

fn live_conn(srv: &TestServer, id_dir: &Path, node: &str) -> Connection {
    let conn = connect(&srv.addr, id_dir);
    hello_ok(&conn, node);
    bind(&conn, "Docs", None).unwrap();
    exchange_ledger(&conn, vec![]);
    finish_to_live(&conn, node);
    conn
}

#[test]
fn active_and_resolved_holds_persist_across_restart_and_deliver_once() {
    let dir = tmp_dir("persist_restart");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    let (id_dir, fp) = make_identity(&dir, "id");
    let mk = |dir: &Path| {
        start_server(
            dir,
            vec![share_def("s1", "Docs", &root)],
            vec![grant("s1", "alice", "editor", "")],
            |kc| allow_client(kc, &fp, Some("alice")),
            None,
        )
    };

    let srv1 = mk(&dir);
    let conn = bind_handshake_conn(&srv1, &id_dir, "alice");
    let sample = vec![PathBuf::from("a.txt"), PathBuf::from("b.txt")];
    conn.send(&Message::TripwireReport {
        client_ref: "persist-ref".into(),
        count: 2,
        sample: sample.clone(),
    })
    .unwrap();
    let id1 = match recv_ack(&conn) {
        Message::TripwireReportAck {
            client_ref,
            hold_id: Some(id),
            count: 2,
            reason: None,
        } => {
            assert_eq!(client_ref, "persist-ref");
            assert!(id.starts_with("client-rescan-"));
            id
        }
        other => panic!("unexpected ack {other:?}"),
    };
    conn.shutdown();
    assert!(root.join(".bh_filesync/holds.json").exists());
    let on_disk = load_share(&root, "s1").unwrap();
    assert_eq!(on_disk.len(), 1);
    assert_eq!(on_disk[0].hold_id, id1);
    assert!(on_disk[0].is_active());
    drop(srv1);

    // Restart: active hold restored from holds.json, same id on re-report.
    let srv2 = mk(&dir);
    let restored = srv2.server.list_holds("s1");
    assert_eq!(restored.len(), 1);
    assert_eq!(restored[0].hold_id, id1);
    assert_eq!(restored[0].origin, HoldOrigin::ClientRescan);
    assert_eq!(restored[0].fingerprint.as_deref(), Some(fp.as_str()));
    assert_eq!(restored[0].client_ref.as_deref(), Some("persist-ref"));
    let conn_r = bind_handshake_conn(&srv2, &id_dir, "alice");
    conn_r
        .send(&Message::TripwireReport {
            client_ref: "persist-ref".into(),
            count: 2,
            sample: sample.clone(),
        })
        .unwrap();
    match recv_ack(&conn_r) {
        Message::TripwireReportAck {
            hold_id: Some(id), ..
        } => assert_eq!(id, id1, "active reconnect reuses hold id"),
        other => panic!("unexpected ack {other:?}"),
    }
    conn_r.shutdown();
    drop(srv2);

    // Restart, resolve while the device is offline: resolution persists as
    // resolved-undelivered and is not listed as active.
    let srv3 = mk(&dir);
    srv3.server
        .resolve_hold("s1", &id1, HoldDecision::Confirm)
        .unwrap();
    assert!(srv3.server.list_holds("s1").is_empty());
    let on_disk = load_share(&root, "s1").unwrap();
    assert_eq!(on_disk.len(), 1);
    assert!(on_disk[0].is_resolved_undelivered());
    assert!(on_disk[0].resolved_ms.is_some());
    drop(srv3);

    // Restart again: resolved-undelivered restored and delivered once, then
    // expired/removed from memory and disk.
    let srv4 = mk(&dir);
    assert!(srv4.server.list_holds("s1").is_empty());
    assert_eq!(
        srv4.server
            .holds_handle()
            .lock()
            .resolved_undelivered("s1", &fp)
            .len(),
        1
    );
    let conn2 = bind_handshake_conn(&srv4, &id_dir, "alice");
    conn2
        .send(&Message::TripwireReport {
            client_ref: "persist-ref".into(),
            count: 2,
            sample: sample.clone(),
        })
        .unwrap();
    match recv_ack(&conn2) {
        Message::TripwireReportAck {
            client_ref,
            hold_id: Some(id),
            ..
        } => {
            assert_eq!(client_ref, "persist-ref");
            assert_eq!(id, id1);
        }
        other => panic!("unexpected ack {other:?}"),
    }
    match recv_matching(&conn2, Duration::from_secs(4), |m| {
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
    assert!(srv4
        .server
        .holds_handle()
        .lock()
        .resolved_undelivered("s1", &fp)
        .is_empty());
    assert!(load_share(&root, "s1").unwrap().is_empty());
    conn2.shutdown();
    drop(srv4);

    // Delivered record stays gone across restart; re-reporting the same paths
    // creates a fresh incident with a new server-generated id.
    let srv5 = mk(&dir);
    assert!(srv5.server.list_holds("s1").is_empty());
    assert!(load_share(&root, "s1").unwrap().is_empty());
    let conn3 = bind_handshake_conn(&srv5, &id_dir, "alice");
    conn3
        .send(&Message::TripwireReport {
            client_ref: "persist-ref".into(),
            count: 2,
            sample,
        })
        .unwrap();
    match recv_ack(&conn3) {
        Message::TripwireReportAck {
            hold_id: Some(id2), ..
        } => assert_ne!(id2, id1, "later incident must get a fresh hold id"),
        other => panic!("unexpected ack {other:?}"),
    }
    conn3.shutdown();
}

#[test]
fn missing_holds_json_reconciles_legacy_held_tombstones() {
    let dir = tmp_dir("legacy_held");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    seed_files(&root, 30);
    let deleted: Vec<PathBuf> = (0..20)
        .map(|i| PathBuf::from(format!("f{i:04}.txt")))
        .collect();
    {
        let e = SyncEngine::new(root.clone(), "old-srv".into(), no_ex());
        e.scan().unwrap();
        let entries: Vec<(PathBuf, Option<String>, Option<u64>)> =
            deleted.iter().map(|p| (p.clone(), None, None)).collect();
        e.record_deletes_batch(
            &entries,
            now_ms(),
            "old-srv",
            TombstoneOrigin::Held,
        );
        assert_eq!(
            e.tombstone_paths_with_origin(TombstoneOrigin::Held).len(),
            20
        );
    }
    assert!(!root.join(".bh_filesync/holds.json").exists());

    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |_kc| {},
        None,
    );
    let holds = srv.server.list_holds("s1");
    assert_eq!(holds.len(), 1, "legacy Held tombstones synthesize a hold");
    assert_eq!(holds[0].origin, HoldOrigin::ServerRescan);
    assert_eq!(holds[0].count, 20);
    assert_eq!(holds[0].paths.len(), 20);
    assert_eq!(holds[0].sample.len(), 20);
    assert!(holds[0].hold_id.starts_with("server-rescan-"));
    // Synthesized hold persisted so admin decisions survive another restart.
    let on_disk = load_share(&root, "s1").unwrap();
    assert_eq!(on_disk.len(), 1);
    assert_eq!(on_disk[0].hold_id, holds[0].hold_id);
    drop(srv);
}

#[test]
fn corrupt_holds_json_is_preserved_and_share_stays_working() {
    let dir = tmp_dir("corrupt_holds");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    seed_files(&root, 5);
    let bh = root.join(".bh_filesync");
    std::fs::create_dir_all(&bh).unwrap();
    std::fs::write(bh.join("holds.json"), b"{ this is not json").unwrap();

    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |_kc| {},
        None,
    );
    // Share still works; no holds loaded.
    assert!(srv.server.list_holds("s1").is_empty());
    srv.engines["s1"].clone().scan().unwrap();
    // Corrupt primary is preserved and a forensic backup exists.
    assert_eq!(
        std::fs::read(bh.join("holds.json")).unwrap(),
        b"{ this is not json"
    );
    let backups: Vec<_> = std::fs::read_dir(&bh)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("holds.json.corrupt-")
        })
        .collect();
    assert_eq!(backups.len(), 1);
    assert_eq!(std::fs::read(backups[0].path()).unwrap(), b"{ this is not json");
}

#[test]
fn viewer_report_rejected_cross_device_isolation_cap_and_id_spoof() {
    let dir = tmp_dir("report_validation");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    seed_files(&root, 3);
    let (id_bob, fp_bob) = make_identity(&dir, "bob");
    let (id_alice, fp_alice) = make_identity(&dir, "alice");
    let (id_carol, fp_carol) = make_identity(&dir, "carol");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![
            grant("s1", "bob", "viewer", ""),
            grant("s1", "alice", "editor", ""),
            grant("s1", "carol", "editor", ""),
        ],
        |kc| {
            allow_client(kc, &fp_bob, Some("bob"));
            allow_client(kc, &fp_alice, Some("alice"));
            allow_client(kc, &fp_carol, Some("carol"));
        },
        None,
    );

    // Viewer (read-only) report is rejected with ack reason.
    let conn_b = bind_handshake_conn(&srv, &id_bob, "bob");
    conn_b
        .send(&Message::TripwireReport {
            client_ref: "viewer-ref".into(),
            count: 1,
            sample: vec![PathBuf::from("f0000.txt")],
        })
        .unwrap();
    match recv_ack(&conn_b) {
        Message::TripwireReportAck {
            client_ref,
            hold_id: None,
            reason: Some(reason),
            ..
        } => {
            assert_eq!(client_ref, "viewer-ref");
            assert!(reason.to_ascii_lowercase().contains("editor"));
        }
        other => panic!("expected rejection ack, got {other:?}"),
    }
    assert!(srv.server.list_holds("s1").is_empty());
    conn_b.shutdown();

    // Alice reports: accepted with server-generated id.
    let conn_a = bind_handshake_conn(&srv, &id_alice, "alice");
    conn_a
        .send(&Message::TripwireReport {
            client_ref: "same-ref".into(),
            count: 1,
            sample: vec![PathBuf::from("f0000.txt")],
        })
        .unwrap();
    let id_a = match recv_ack(&conn_a) {
        Message::TripwireReportAck {
            hold_id: Some(id), ..
        } => id,
        other => panic!("unexpected ack {other:?}"),
    };

    // Carol reports the same client_ref: separate hold, never overwrites
    // Alice's device metadata. Using Alice's server hold id as client_ref is
    // also harmless (cannot overwrite another hold).
    let conn_c = bind_handshake_conn(&srv, &id_carol, "carol");
    conn_c
        .send(&Message::TripwireReport {
            client_ref: "same-ref".into(),
            count: 1,
            sample: vec![PathBuf::from("f0001.txt")],
        })
        .unwrap();
    let id_c = match recv_ack(&conn_c) {
        Message::TripwireReportAck {
            hold_id: Some(id), ..
        } => id,
        other => panic!("unexpected ack {other:?}"),
    };
    assert_ne!(id_a, id_c, "second device gets a separate hold");
    conn_c
        .send(&Message::TripwireReport {
            client_ref: id_a.clone(),
            count: 1,
            sample: vec![PathBuf::from("f0002.txt")],
        })
        .unwrap();
    let id_spoof = match recv_ack(&conn_c) {
        Message::TripwireReportAck {
            hold_id: Some(id), ..
        } => id,
        other => panic!("unexpected ack {other:?}"),
    };
    assert_ne!(id_spoof, id_a);
    {
        let reg = srv.server.holds_handle();
        let reg = reg.lock();
        let ha = reg.get(&id_a).unwrap();
        assert_eq!(ha.fingerprint.as_deref(), Some(fp_alice.as_str()));
        assert_eq!(ha.bound_user.as_deref(), Some("alice"));
        assert_eq!(
            ha.sample,
            vec![PathBuf::from("f0000.txt")],
            "Alice's hold metadata unchanged"
        );
        assert_eq!(reg.get(&id_spoof).unwrap().fingerprint.as_deref(), Some(fp_carol.as_str()));
    }

    // Per-device open hold cap: Carol has 2 active; fill to the cap then the
    // next distinct report is rejected.
    let mut carol_holds = 2usize;
    let mut idx = 0usize;
    while carol_holds < MAX_OPEN_HOLDS_PER_DEVICE {
        let cref = format!("cap-ref-{idx}");
        idx += 1;
        conn_c
            .send(&Message::TripwireReport {
                client_ref: cref,
                count: 1,
                sample: vec![PathBuf::from("f0000.txt")],
            })
            .unwrap();
        match recv_ack(&conn_c) {
            Message::TripwireReportAck {
                hold_id: Some(_), ..
            } => {}
            other => panic!("expected accepted cap report, got {other:?}"),
        }
        carol_holds += 1;
    }
    conn_c
        .send(&Message::TripwireReport {
            client_ref: "over-cap-ref".into(),
            count: 1,
            sample: vec![PathBuf::from("f0000.txt")],
        })
        .unwrap();
    match recv_ack(&conn_c) {
        Message::TripwireReportAck {
            client_ref,
            hold_id: None,
            reason: Some(reason),
            ..
        } => {
            assert_eq!(client_ref, "over-cap-ref");
            assert!(reason.to_ascii_lowercase().contains("limit"));
        }
        other => panic!("expected cap rejection ack, got {other:?}"),
    }
    // Resolving one of Carol's holds frees an open slot.
    srv.server
        .resolve_hold("s1", &id_c, HoldDecision::Discard)
        .unwrap();
    conn_c
        .send(&Message::TripwireReport {
            client_ref: "over-cap-ref".into(),
            count: 1,
            sample: vec![PathBuf::from("f0000.txt")],
        })
        .unwrap();
    match recv_ack(&conn_c) {
        Message::TripwireReportAck {
            client_ref,
            hold_id: Some(_),
            reason: None,
            ..
        } => assert_eq!(client_ref, "over-cap-ref"),
        other => panic!("expected accepted after resolve, got {other:?}"),
    }
    conn_a.shutdown();
    conn_c.shutdown();
}

#[test]
fn cross_share_report_with_same_client_ref_never_overwrites() {
    let dir = tmp_dir("cross_share_report");
    let root1 = make_share_root(&dir, "root1", "s1", MarkerState::Bound);
    let root2 = make_share_root(&dir, "root2", "s2", MarkerState::Bound);
    seed_files(&root1, 2);
    seed_files(&root2, 2);
    let (id_dir, fp) = make_identity(&dir, "id");
    let srv = start_server(
        &dir,
        vec![
            share_def("s1", "Docs", &root1),
            share_def("s2", "Other", &root2),
        ],
        vec![
            grant("s1", "alice", "editor", ""),
            grant("s2", "alice", "editor", ""),
        ],
        |kc| allow_client(kc, &fp, Some("alice")),
        None,
    );
    let conn1 = bind_handshake_conn(&srv, &id_dir, "alice");
    conn1
        .send(&Message::TripwireReport {
            client_ref: "shared-ref".into(),
            count: 1,
            sample: vec![PathBuf::from("f0000.txt")],
        })
        .unwrap();
    let id1 = match recv_ack(&conn1) {
        Message::TripwireReportAck {
            hold_id: Some(id), ..
        } => id,
        other => panic!("unexpected ack {other:?}"),
    };

    let conn2 = connect(&srv.addr, &id_dir);
    hello_ok(&conn2, "alice");
    bind(&conn2, "Other", None).unwrap();
    match recv(&conn2) {
        Message::LedgerExchange { .. } => {}
        other => panic!("expected LedgerExchange, got {other:?}"),
    }
    conn2
        .send(&Message::TripwireReport {
            client_ref: "shared-ref".into(),
            count: 1,
            sample: vec![PathBuf::from("f0000.txt")],
        })
        .unwrap();
    let id2 = match recv_ack(&conn2) {
        Message::TripwireReportAck {
            hold_id: Some(id), ..
        } => id,
        other => panic!("unexpected ack {other:?}"),
    };
    assert_ne!(id1, id2, "same client_ref on another share is a separate hold");
    // Using share 1's hold id as client_ref on share 2 cannot overwrite it.
    conn2
        .send(&Message::TripwireReport {
            client_ref: id1.clone(),
            count: 1,
            sample: vec![PathBuf::from("f0001.txt")],
        })
        .unwrap();
    let id3 = match recv_ack(&conn2) {
        Message::TripwireReportAck {
            hold_id: Some(id), ..
        } => id,
        other => panic!("unexpected ack {other:?}"),
    };
    assert_ne!(id3, id1);
    {
        let reg = srv.server.holds_handle();
        let reg = reg.lock();
        let h1 = reg.get(&id1).unwrap();
        assert_eq!(h1.share_id, "s1");
        assert_eq!(h1.client_ref.as_deref(), Some("shared-ref"));
        assert_eq!(h1.sample, vec![PathBuf::from("f0000.txt")]);
        assert_eq!(reg.get(&id2).unwrap().share_id, "s2");
    }
    conn1.shutdown();
    conn2.shutdown();
}

#[test]
fn resolution_delivered_only_to_matching_fingerprint() {
    let dir = tmp_dir("targeted_resolution");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    seed_files(&root, 3);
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
    let conn_a = live_conn(&srv, &id_a, "alice");
    let conn_b = live_conn(&srv, &id_b, "bob");
    wait_until("both live peers", Duration::from_secs(4), || {
        srv.server.connected_peers("s1") >= 2
    });

    conn_a
        .send(&Message::TripwireReport {
            client_ref: "ref-a".into(),
            count: 1,
            sample: vec![PathBuf::from("f0000.txt")],
        })
        .unwrap();
    let id_hold_a = match recv_ack(&conn_a) {
        Message::TripwireReportAck {
            hold_id: Some(id), ..
        } => id,
        other => panic!("unexpected ack {other:?}"),
    };
    conn_b
        .send(&Message::TripwireReport {
            client_ref: "ref-b".into(),
            count: 1,
            sample: vec![PathBuf::from("f0001.txt")],
        })
        .unwrap();
    let id_hold_b = match recv_ack(&conn_b) {
        Message::TripwireReportAck {
            hold_id: Some(id), ..
        } => id,
        other => panic!("unexpected ack {other:?}"),
    };

    // Resolving Alice's hold delivers only to Alice, not Bob.
    srv.server
        .resolve_hold("s1", &id_hold_a, HoldDecision::Confirm)
        .unwrap();
    match recv_matching(&conn_a, Duration::from_secs(4), |m| {
        matches!(m, Message::TripwireResolved { .. })
    })
    .expect("resolved delivered to target device")
    {
        Message::TripwireResolved {
            hold_id, discard, ..
        } => {
            assert_eq!(hold_id, id_hold_a);
            assert!(!discard);
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(
        !try_recv(&conn_b, Duration::from_millis(400))
            .map(|m| matches!(m, Message::TripwireResolved { .. }))
            .unwrap_or(false),
        "non-target device must not receive TripwireResolved"
    );
    assert!(srv
        .server
        .holds_handle()
        .lock()
        .get(&id_hold_a)
        .is_none());
    assert!(srv
        .server
        .list_holds("s1")
        .iter()
        .any(|h| h.hold_id == id_hold_b));

    // Resolving Bob's hold delivers only to Bob.
    srv.server
        .resolve_hold("s1", &id_hold_b, HoldDecision::Discard)
        .unwrap();
    match recv_matching(&conn_b, Duration::from_secs(4), |m| {
        matches!(m, Message::TripwireResolved { .. })
    })
    .expect("resolved delivered to Bob")
    {
        Message::TripwireResolved {
            hold_id, discard, ..
        } => {
            assert_eq!(hold_id, id_hold_b);
            assert!(discard);
        }
        other => panic!("unexpected {other:?}"),
    }
    assert!(
        !try_recv(&conn_a, Duration::from_millis(300))
            .map(|m| matches!(m, Message::TripwireResolved { .. }))
            .unwrap_or(false),
        "Alice must not receive Bob's resolution"
    );
    conn_a.shutdown();
    conn_b.shutdown();
}

#[test]
fn resolution_before_ack_is_held_until_report_then_delivered() {
    let dir = tmp_dir("resolve_before_ack");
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
    wait_until("peer live", Duration::from_secs(4), || {
        srv.server.connected_peers("s1") >= 1
    });

    let sample = vec![PathBuf::from("f0000.txt")];
    let hold_id = {
        let handle = srv.server.holds_handle();
        let mut reg = handle.lock();
        let rec = reg
            .register_client_report(
                "s1",
                &fp,
                Some("alice-node".into()),
                Some("alice".into()),
                "race-ref",
                sample.clone(),
                1,
                now_ms(),
            )
            .unwrap();
        assert!(!rec.announced, "freshly registered hold is unannounced");
        rec.hold_id
    };
    let resolved = srv
        .server
        .resolve_hold("s1", &hold_id, HoldDecision::Confirm)
        .unwrap();
    assert!(
        resolved.is_resolved_undelivered(),
        "unannounced hold must stay resolved-but-undelivered"
    );
    {
        let handle = srv.server.holds_handle();
        let reg = handle.lock();
        let rec = reg.get(&hold_id).expect("hold still registered");
        assert!(rec.is_resolved_undelivered());
        assert!(!rec.announced);
    }
    assert!(
        recv_matching(&conn, Duration::from_millis(300), |m| {
            matches!(m, Message::TripwireResolved { .. })
        })
        .is_none(),
        "unannounced hold must not receive TripwireResolved before TripwireReportAck"
    );

    conn.send(&Message::TripwireReport {
        client_ref: "race-ref".into(),
        count: 1,
        sample: sample.clone(),
    })
    .unwrap();
    match recv_ack(&conn) {
        Message::TripwireReportAck {
            client_ref,
            hold_id: Some(id),
            count: 1,
            reason: None,
        } => {
            assert_eq!(client_ref, "race-ref");
            assert_eq!(id, hold_id);
        }
        other => panic!("unexpected ack {other:?}"),
    }
    match recv_matching(&conn, Duration::from_secs(4), |m| {
        matches!(m, Message::TripwireResolved { .. })
    })
    .expect("resolution delivered after ack")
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
        other => panic!("unexpected resolution {other:?}"),
    }
    assert!(srv
        .server
        .holds_handle()
        .lock()
        .resolved_undelivered("s1", &fp)
        .is_empty());
    assert!(srv
        .server
        .holds_handle()
        .lock()
        .get(&hold_id)
        .is_none());
    assert!(load_share(&root, "s1").unwrap().is_empty());
    conn.shutdown();
}

#[test]
fn initial_sync_missed_deletes_are_grouped_by_stamp_and_deleter() {
    let dir = tmp_dir("grouped_missed_deletes");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    let (id_dir, fp) = make_identity(&dir, "id");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |kc| allow_client(kc, &fp, Some("alice")),
        None,
    );
    let engine = srv.engines["s1"].clone();
    let stamp_a = now_ms() + 10_000;
    let stamp_b = stamp_a + 10_000;
    let batch_a: Vec<(PathBuf, Option<String>, Option<u64>)> = (0..6)
        .map(|i| (PathBuf::from(format!("a{i}.txt")), None, None))
        .collect();
    let batch_b: Vec<(PathBuf, Option<String>, Option<u64>)> = (0..5)
        .map(|i| (PathBuf::from(format!("b{i}.txt")), None, None))
        .collect();
    engine.record_deletes_batch(&batch_a, stamp_a, "srv-a", TombstoneOrigin::Other);
    engine.record_deletes_batch(&batch_b, stamp_b, "srv-b", TombstoneOrigin::Other);

    let conn = connect(&srv.addr, &id_dir);
    hello_ok(&conn, "alice");
    bind(&conn, "Docs", None).unwrap();
    exchange_ledger(&conn, vec![]);
    let mut client_manifest = Manifest {
        files: HashMap::new(),
        node_id: "alice".into(),
    };
    for (p, _, _) in batch_a.iter().chain(batch_b.iter()) {
        client_manifest
            .files
            .insert(p.clone(), file_meta(&p.to_string_lossy(), b"old", 100));
    }
    conn.send(&Message::ManifestExchange(client_manifest))
        .unwrap();
    let mut frames: Vec<(u64, String, Vec<PathBuf>)> = Vec::new();
    loop {
        match recv(&conn) {
            Message::Delete {
                paths,
                deleted_at_ms,
                deleter,
            } => {
                frames.push((deleted_at_ms, deleter, paths));
            }
            Message::SyncComplete => break,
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
            other => panic!("unexpected initial-sync frame: {other:?}"),
        }
    }
    assert_eq!(frames.len(), 2, "deletes must be grouped, got {frames:?}");
    assert_eq!(frames[0].0, stamp_a);
    assert_eq!(frames[0].1, "srv-a");
    assert_eq!(frames[0].2.len(), 6);
    assert_eq!(frames[1].0, stamp_b);
    assert_eq!(frames[1].1, "srv-b");
    assert_eq!(frames[1].2.len(), 5);
    let all: Vec<PathBuf> = frames
        .iter()
        .flat_map(|(_, _, paths)| paths.iter().cloned())
        .collect();
    for (p, _, _) in batch_a.iter().chain(batch_b.iter()) {
        assert!(all.contains(p), "missing pushed delete {p:?}");
    }
    conn.send(&Message::SyncComplete).unwrap();
    conn.shutdown();
}

#[test]
fn server_rescan_same_paths_new_incident_gets_fresh_id_after_delivery() {
    let dir = tmp_dir("rescan_new_incident");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    std::fs::create_dir_all(&root).unwrap();
    write_marker(
        &root,
        &ShareMarker {
            share_id: "s1".into(),
            state: MarkerState::Bound,
        },
    )
    .unwrap();
    seed_files(&root, 30);
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |_kc| {},
        None,
    );
    let engine = srv.engines["s1"].clone();
    engine.scan().unwrap();
    let mut deleted = Vec::new();
    for i in 0..20 {
        let name = format!("f{i:04}.txt");
        std::fs::remove_file(root.join(&name)).unwrap();
        deleted.push(PathBuf::from(name));
    }
    engine.scan_ignoring_live_delete_tags().unwrap();
    let report = engine.take_scan_report().unwrap();
    let rec1 = srv.server.check_scan_report("s1", &report).unwrap();
    // Active re-detection of the same paths reuses the id.
    let rec1_again = srv.server.check_scan_report("s1", &report).unwrap();
    assert_eq!(rec1.hold_id, rec1_again.hold_id);
    // Confirm applies and removes the server-rescan hold (no target device).
    srv.server
        .resolve_hold("s1", &rec1.hold_id, HoldDecision::Confirm)
        .unwrap();
    assert!(srv.server.list_holds("s1").is_empty());
    assert!(!root.join(".bh_filesync/holds.json").exists()
        || load_share(&root, "s1").unwrap().is_empty());
    // A later deletion of the same path set is a new incident/new id.
    let rec2 = srv.server.check_scan_report("s1", &report).unwrap();
    assert_ne!(rec2.hold_id, rec1.hold_id);
    assert_eq!(rec2.paths.len(), 20);
}

#[test]
fn corrupt_holds_json_backed_up_while_reconstructing_from_held_tombstones() {
    let dir = tmp_dir("corrupt_holds_held");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    seed_files(&root, 30);
    let deleted: Vec<PathBuf> = (0..20)
        .map(|i| PathBuf::from(format!("f{i:04}.txt")))
        .collect();
    {
        let e = SyncEngine::new(root.clone(), "old-srv".into(), no_ex());
        e.scan().unwrap();
        let entries: Vec<(PathBuf, Option<String>, Option<u64>)> =
            deleted.iter().map(|p| (p.clone(), None, None)).collect();
        e.record_deletes_batch(
            &entries,
            now_ms(),
            "old-srv",
            TombstoneOrigin::Held,
        );
    }
    let bh = root.join(".bh_filesync");
    std::fs::create_dir_all(&bh).unwrap();
    let corrupt = b"{ corrupt holds with active Held tombstones";
    std::fs::write(bh.join("holds.json"), corrupt).unwrap();

    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |_kc| {},
        None,
    );
    let holds = srv.server.list_holds("s1");
    assert_eq!(holds.len(), 1, "legacy Held tombstones reconstruct a hold");
    assert_eq!(holds[0].origin, HoldOrigin::ServerRescan);
    assert_eq!(holds[0].count, 20);
    // Corrupt bytes are preserved in a forensic backup.
    let backups: Vec<_> = std::fs::read_dir(&bh)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("holds.json.corrupt-")
        })
        .collect();
    assert_eq!(backups.len(), 1);
    assert_eq!(std::fs::read(backups[0].path()).unwrap(), corrupt);
    // Primary file was replaced by the reconciled valid hold registry.
    let reloaded = load_share(&root, "s1").unwrap();
    assert_eq!(reloaded.len(), 1);
    assert_eq!(reloaded[0].hold_id, holds[0].hold_id);
}
