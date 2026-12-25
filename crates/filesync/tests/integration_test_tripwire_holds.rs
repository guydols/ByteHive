#![cfg(target_os = "linux")]

//! Tripwire deep tests: thresholds per origin, accepted <20 miss,
//! live-watcher exclusion, hold-only-deletes, confirm/discard per origin,
//! chunked TripwireResolved (500), re-detect after reconnect, client rescan
//! hold + sender retain/backoff + client cannot resolve, inbound ledger,
//! server rescan and HTTP holds endpoints.

mod test_support;
use test_support::*;

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use bytehive_core::app::{App, AppContext};
use bytehive_core::config::FrameworkConfig;
use bytehive_core::http::{HttpRequest, HttpResponse};
use bytehive_core::safefs::{write_marker, MarkerState, ShareMarker};
use bytehive_core::shares::ShareStore;
use bytehive_core::users::{AuthContext, AuthMethod, UserStore, GROUP_ADMIN};
use bytehive_core::MessageBus;
use bytehive_filesync::client::{Client, ClientShareStatus};
use bytehive_filesync::common::PendingChanges;
use bytehive_filesync::exclusions::{ExclusionConfig, Exclusions};
use bytehive_filesync::ledger::{now_ms, TombstoneOrigin};
use bytehive_filesync::protocol::*;
use bytehive_filesync::tripwire::{
    chunk_paths, client_ref, inbound_delete_entries, load_share, new_hold_id, sample_of,
    threshold, trips, HoldDecision, HoldOrigin, SAMPLE_MAX,
};
use bytehive_filesync::sync_engine::SyncEngine;
use bytehive_filesync::transport::Connection;
use bytehive_filesync::FileSyncApp;
use std::time::Instant;

fn no_ex() -> Arc<Exclusions> {
    Arc::new(Exclusions::compile(&ExclusionConfig::default()))
}

fn seed_files(root: &Path, n: usize) {
    std::fs::create_dir_all(root).unwrap();
    for i in 0..n {
        std::fs::write(root.join(format!("f{i:04}.txt")), format!("content-{i}")).unwrap();
    }
}

#[test]
fn tripwire_thresholds_hold_id_and_chunking_unit() {
    assert_eq!(threshold(HoldOrigin::ServerRescan, 0), 20);
    assert_eq!(threshold(HoldOrigin::ServerRescan, 199), 20);
    assert_eq!(threshold(HoldOrigin::ServerRescan, 200), 20);
    assert_eq!(threshold(HoldOrigin::ServerRescan, 300), 30);
    assert_eq!(threshold(HoldOrigin::ClientRescan, 500), 50);
    assert_eq!(threshold(HoldOrigin::InboundLedger, 0), 100);
    assert_eq!(threshold(HoldOrigin::InboundLedger, 499), 100);
    assert_eq!(threshold(HoldOrigin::InboundLedger, 600), 120);
    assert_eq!(threshold(HoldOrigin::LiveDelete, 0), 20);
    assert_eq!(threshold(HoldOrigin::LiveDelete, 199), 20);
    assert_eq!(threshold(HoldOrigin::LiveDelete, 400), 40);

    assert!(!trips(HoldOrigin::ServerRescan, 19, 19));
    assert!(trips(HoldOrigin::ServerRescan, 19, 20));
    assert!(!trips(HoldOrigin::ServerRescan, 300, 29));
    assert!(trips(HoldOrigin::ServerRescan, 300, 30));
    assert!(!trips(HoldOrigin::InboundLedger, 600, 119));
    assert!(trips(HoldOrigin::InboundLedger, 600, 120));
    assert!(!trips(HoldOrigin::LiveDelete, 19, 19));
    assert!(trips(HoldOrigin::LiveDelete, 19, 20));
    assert!(!trips(HoldOrigin::LiveDelete, 400, 39));
    assert!(trips(HoldOrigin::LiveDelete, 400, 40));
    assert!(!trips(HoldOrigin::ServerRescan, 0, 0));

    let paths = vec![PathBuf::from("b"), PathBuf::from("a"), PathBuf::from("a")];
    let id1 = client_ref("s1", &paths);
    let id2 = client_ref("s1", &[PathBuf::from("a"), PathBuf::from("b")]);
    assert_eq!(id1, id2, "client_ref must be order-independent/deterministic");
    assert_ne!(id1, client_ref("s2", &paths));
    assert_ne!(id1, client_ref("s1", &[PathBuf::from("a")]));
    // Server-generated incident ids are unique even with identical inputs.
    let s1 = new_hold_id("s1", HoldOrigin::ServerRescan, None, 123);
    let s2 = new_hold_id("s1", HoldOrigin::ServerRescan, None, 123);
    assert_ne!(s1, s2);
    assert!(s1.starts_with("server-rescan-"));
    assert_ne!(
        new_hold_id("s1", HoldOrigin::ClientRescan, Some("dev"), 123),
        new_hold_id("s1", HoldOrigin::ClientRescan, Some("dev2"), 123)
    );

    let many: Vec<PathBuf> = (0..25).map(|i| PathBuf::from(format!("p{i:02}"))).collect();
    assert_eq!(sample_of(&many).len(), SAMPLE_MAX);
    let chunks = chunk_paths(&many);
    assert_eq!(chunks.len(), 1);
    let big: Vec<PathBuf> = (0..1200).map(|i| PathBuf::from(format!("p{i:04}"))).collect();
    let chunks = chunk_paths(&big);
    assert_eq!(chunks.iter().map(|c| c.len()).collect::<Vec<_>>(), vec![500, 500, 200]);
    assert_eq!(chunks.iter().map(|c| c.len()).sum::<usize>(), 1200);
    assert_eq!(chunk_paths(&[]), vec![Vec::<PathBuf>::new()]);

    let dtos = vec![
        tomb("a", 1),
        TombstoneDto {
            alive: true,
            ..tomb("b", 1)
        },
    ];
    assert_eq!(inbound_delete_entries(&dtos).len(), 1);
    let deletes = inbound_delete_entries(&dtos);
    assert_eq!(deletes[0].path, PathBuf::from("a"));
}

#[test]
fn pending_changes_drop_only_held_deletes() {
    let mut p = PendingChanges::new();
    p.changes.insert(PathBuf::from("changed.txt"));
    p.ready.insert(PathBuf::from("ready.txt"));
    p.deletes.insert(PathBuf::from("gone1.txt"));
    p.deletes.insert(PathBuf::from("gone2.txt"));
    p.deletes.insert(PathBuf::from("kept.txt"));
    let dropped = p.drop_held_deletes(&[PathBuf::from("gone1.txt"), PathBuf::from("gone2.txt")]);
    assert_eq!(dropped.len(), 2);
    assert!(p.deletes.contains(Path::new("kept.txt")));
    assert!(!p.deletes.contains(Path::new("gone1.txt")));
    assert!(p.changes.contains(Path::new("changed.txt")), "non-deletes still sync");
    assert!(p.ready.contains(Path::new("ready.txt")));
}

#[test]
fn server_rescan_hold_threshold_miss_and_confirm_discard() {
    // <20 accepted miss.
    let dir = tmp_dir("srv_miss");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    seed_files(&root, 25);
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |_kc| {},
        None,
    );
    let engine = srv.engines["s1"].clone();
    engine.scan().unwrap();
    for i in 0..19 {
        std::fs::remove_file(root.join(format!("f{i:04}.txt"))).unwrap();
    }
    engine.scan_ignoring_live_delete_tags().unwrap();
    let report = engine.take_scan_report().unwrap();
    assert_eq!(report.deleted_paths.len(), 19);
    assert!(srv.server.check_scan_report("s1", &report).is_none());
    assert!(srv.server.list_holds("s1").is_empty());

    // Live-watcher tagged deletes are excluded from rescan counts.
    let dir2 = tmp_dir("srv_live");
    let root2 = make_share_root(&dir2, "root", "s1", MarkerState::Bound);
    seed_files(&root2, 30);
    let srv2 = start_server(
        &dir2,
        vec![share_def("s1", "Docs", &root2)],
        vec![grant("s1", "alice", "editor", "")],
        |_kc| {},
        None,
    );
    let e2 = srv2.engines["s1"].clone();
    e2.scan().unwrap();
    for i in 0..20 {
        let p = PathBuf::from(format!("f{i:04}.txt"));
        std::fs::remove_file(root2.join(&p)).unwrap();
        e2.tag_live_delete(&p);
    }
    e2.scan().unwrap();
    let report = e2.take_scan_report().unwrap();
    assert!(report.deleted_paths.is_empty(), "live-tagged deletes excluded");
    assert!(srv2.server.check_scan_report("s1", &report).is_none());

    // >=20 trip, hold only tombstones, confirm propagates.
    let dir3 = tmp_dir("srv_hold");
    let root3 = make_share_root(&dir3, "root", "s1", MarkerState::Bound);
    seed_files(&root3, 30);
    let (id_dir, fp) = make_identity(&dir3, "id");
    let srv3 = start_server(
        &dir3,
        vec![share_def("s1", "Docs", &root3)],
        vec![grant("s1", "alice", "editor", "")],
        |kc| allow_client(kc, &fp, Some("alice")),
        None,
    );
    let e3 = srv3.engines["s1"].clone();
    e3.scan().unwrap();
    let mut deleted = Vec::new();
    for i in 0..20 {
        let name = format!("f{i:04}.txt");
        std::fs::remove_file(root3.join(&name)).unwrap();
        deleted.push(PathBuf::from(name));
    }
    e3.scan_ignoring_live_delete_tags().unwrap();
    let report = e3.take_scan_report().unwrap();
    assert!(trips(
        HoldOrigin::ServerRescan,
        report.pre_manifest_entries,
        report.deleted_paths.len() as u64
    ));
    let rec = srv3.server.check_scan_report("s1", &report).unwrap();
    assert_eq!(rec.origin, HoldOrigin::ServerRescan);
    assert_eq!(rec.count, 20);
    assert_eq!(
        e3.tombstone_paths_with_origin(bytehive_filesync::ledger::TombstoneOrigin::Held).len(),
        20
    );
    // Held tombstones are excluded from outbound ledger while held.
    let outbound = e3.ledger_entries_unheld();
    assert!(outbound.iter().all(|e| !deleted.contains(&e.path)));

    let conn = connect(&srv3.addr, &id_dir);
    hello_ok(&conn, "alice");
    bind(&conn, "Docs", None).unwrap();
    let server_ledger = exchange_ledger(&conn, vec![]);
    assert!(server_ledger.iter().all(|e| !deleted.contains(&e.path)));
    finish_to_live(&conn, "alice");
    wait_until("peer connected", Duration::from_secs(3), || {
        srv3.server.connected_peers("s1") >= 1
    });

    srv3.server
        .resolve_hold("s1", &rec.hold_id, HoldDecision::Confirm)
        .unwrap();
    assert!(srv3
        .server
        .list_holds("s1")
        .is_empty());
    assert!(
        e3.tombstone_paths_with_origin(bytehive_filesync::ledger::TombstoneOrigin::Held)
            .is_empty(),
        "confirm releases held tombstones"
    );
    // Connected peer receives Delete propagation after confirm.
    let mut got: HashSet<PathBuf> = HashSet::new();
    let deadline = std::time::Instant::now() + Duration::from_secs(4);
    while std::time::Instant::now() < deadline && got.len() < deleted.len() {
        if let Some(m) = try_recv(&conn, Duration::from_millis(100)) {
            if let Message::Delete { paths, .. } = m {
                got.extend(paths);
            }
        }
    }
    for p in &deleted {
        assert!(got.contains(p), "confirm must propagate delete {p:?}; got {got:?}");
    }
    conn.shutdown();

    // Discard forgets tombstones (no tombstones, no wire); clients reupload later.
    let dir4 = tmp_dir("srv_discard");
    let root4 = make_share_root(&dir4, "root", "s1", MarkerState::Bound);
    seed_files(&root4, 30);
    let srv4 = start_server(
        &dir4,
        vec![share_def("s1", "Docs", &root4)],
        vec![grant("s1", "alice", "editor", "")],
        |_kc| {},
        None,
    );
    let e4 = srv4.engines["s1"].clone();
    e4.scan().unwrap();
    let mut deleted4 = Vec::new();
    for i in 0..20 {
        let name = format!("f{i:04}.txt");
        std::fs::remove_file(root4.join(&name)).unwrap();
        deleted4.push(PathBuf::from(name));
    }
    e4.scan_ignoring_live_delete_tags().unwrap();
    let report4 = e4.take_scan_report().unwrap();
    let rec4 = srv4.server.check_scan_report("s1", &report4).unwrap();
    srv4.server
        .resolve_hold("s1", &rec4.hold_id, HoldDecision::Discard)
        .unwrap();
    let snap4 = e4.ledger_snapshot();
    assert!(deleted4.iter().all(|p| !snap4.contains(p)));
}

#[test]
fn chunked_resolved_discard_500_paths_ordered_done() {
    let dir = tmp_dir("chunk");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    std::fs::write(root.join("one.txt"), b"1").unwrap();
    let (id_dir, fp) = make_identity(&dir, "id");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |kc| allow_client(kc, &fp, Some("alice")),
        None,
    );
    srv.engines["s1"].clone().scan().unwrap();
    let conn = connect(&srv.addr, &id_dir);
    hello_ok(&conn, "alice");
    bind(&conn, "Docs", None).unwrap();
    exchange_ledger(&conn, vec![]);
    finish_to_live(&conn, "alice");
    wait_until("peer live", Duration::from_secs(3), || {
        srv.server.connected_peers("s1") >= 1
    });

    let paths: Vec<PathBuf> = (0..1200).map(|i| PathBuf::from(format!("h{i:04}"))).collect();
    let (hid, count) = {
        let holds_handle = srv.server.holds_handle();
        let mut reg = holds_handle.lock();
        let rec = reg.register_inbound_hold(
            "s1",
            &fp,
            Some("node".into()),
            Some("alice".into()),
            paths.clone(),
            paths.len() as u64,
            sample_of(&paths),
            bytehive_filesync::ledger::now_ms(),
        );
        // Simulate the TripwireHold notification having been queued so the
        // live resolution is delivered directly.
        if let Some(r) = reg.get_mut(&rec.hold_id) {
            r.announced = true;
        }
        (rec.hold_id.clone(), rec.count)
    };
    assert_eq!(count, 1200);
    srv.server
        .resolve_hold("s1", &hid, HoldDecision::Discard)
        .unwrap();
    let mut chunks = Vec::new();
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        assert!(std::time::Instant::now() < deadline, "no resolved chunks");
        match recv(&conn) {
            Message::TripwireResolved {
                hold_id,
                discard,
                paths,
                done,
            } => {
                assert_eq!(hold_id, hid);
                assert!(discard);
                chunks.push((paths.len(), done));
                if done {
                    break;
                }
            }
            _ => continue,
        }
    }
    assert_eq!(chunks, vec![(500, false), (500, false), (200, true)]);
    conn.shutdown();
}

#[test]
fn client_rescan_hold_discard_redownloads_and_reports_status() {
    let dir = tmp_dir("cli_rescan_discard");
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
    seed_files(&local, 30);
    let engine = Arc::new(SyncEngine::new(local.clone(), "cli-cr".into(), no_ex()));
    engine.scan().unwrap();
    let deleted: Vec<PathBuf> = (0..20).map(|i| PathBuf::from(format!("f{i:04}.txt"))).collect();
    for p in &deleted {
        std::fs::remove_file(local.join(p)).unwrap();
    }
    let client = Arc::new(Client::new_standalone(
        engine.clone(),
        srv.addr.clone(),
        id_dir.clone(),
        None,
    ));
    client.set_share_binding("Docs", Some("s1".into()));
    let cli = client.clone();
    let session = thread::spawn(move || {
        cli.run();
    });
    wait_until("client-rescan hold", Duration::from_secs(8), || {
        srv.server
            .list_holds("s1")
            .iter()
            .any(|h| h.origin == HoldOrigin::ClientRescan && h.count == 20)
    });
    let hold = srv.server.list_holds("s1").into_iter().next().unwrap();
    assert_eq!(hold.bound_user.as_deref(), Some("alice"));
    assert_eq!(hold.fingerprint.as_deref(), Some(fp.as_str()));
    assert!(hold.sample.len() <= SAMPLE_MAX);
    // Held deletes not propagated; server files remain.
    for p in &deleted {
        assert!(root.join(p).exists(), "held delete must not propagate before resolution");
    }
    assert!(client.status().held_paths.contains(&deleted[0]));
    // Client learns the server-generated hold id via TripwireReportAck and
    // surfaces that id in WaitingAdmin.
    wait_until("client status uses server hold id", Duration::from_secs(5), || {
        matches!(
            &client.status().status,
            ClientShareStatus::WaitingAdmin { hold_id, .. } if hold_id == &hold.hold_id
        )
    });
    assert_eq!(
        engine
            .tombstone_paths_with_origin(bytehive_filesync::ledger::TombstoneOrigin::Held)
            .len(),
        20
    );
    // Client cannot resolve holds: no HTTP surface exists on Client; only the
    // server admin resolve path below changes state.
    wait_until("peer connected", Duration::from_secs(5), || {
        srv.server.connected_peers("s1") >= 1
    });

    srv.server
        .resolve_hold("s1", &hold.hold_id, HoldDecision::Discard)
        .unwrap();
    // Discard forgets tombstones and re-downloads server-wins copies.
    wait_until("redownload after discard", Duration::from_secs(10), || {
        deleted
            .iter()
            .all(|p| local.join(p).exists() && std::fs::read(local.join(p)).is_ok())
    });
    wait_until("held tombstones forgotten", Duration::from_secs(8), || {
        engine
            .tombstone_paths_with_origin(bytehive_filesync::ledger::TombstoneOrigin::Held)
            .is_empty()
    });
    client.shutdown();
    srv.server.shutdown();
    let _ = session.join();
}

#[test]
fn client_rescan_hold_confirm_propagates_new_exchange() {
    let dir = tmp_dir("cli_rescan_confirm");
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
    seed_files(&local, 30);
    let engine = Arc::new(SyncEngine::new(local.clone(), "cli-cc".into(), no_ex()));
    engine.scan().unwrap();
    let deleted: Vec<PathBuf> = (0..20).map(|i| PathBuf::from(format!("f{i:04}.txt"))).collect();
    for p in &deleted {
        std::fs::remove_file(local.join(p)).unwrap();
    }
    let client = Arc::new(Client::new_standalone(
        engine.clone(),
        srv.addr.clone(),
        id_dir.clone(),
        None,
    ));
    client.set_share_binding("Docs", Some("s1".into()));
    let cli = client.clone();
    let session = thread::spawn(move || {
        cli.run();
    });
    wait_until("client-rescan hold", Duration::from_secs(8), || {
        srv.server
            .list_holds("s1")
            .iter()
            .any(|h| h.origin == HoldOrigin::ClientRescan)
    });
    let hold = srv.server.list_holds("s1").into_iter().next().unwrap();
    wait_until("peer connected", Duration::from_secs(5), || {
        srv.server.connected_peers("s1") >= 1
    });
    srv.server
        .resolve_hold("s1", &hold.hold_id, HoldDecision::Confirm)
        .unwrap();

    // Held tombstones are released and re-sent in a new exchange; server
    // converges its ledger and removes the deleted server copies.
    let server_engine = srv.engines["s1"].clone();
    wait_until("server merged confirmed deletes", Duration::from_secs(12), || {
        let snap = server_engine.ledger_snapshot();
        deleted.iter().all(|p| snap.contains(p))
    });
    wait_until("server copies deleted", Duration::from_secs(8), || {
        deleted.iter().all(|p| !root.join(p).exists())
    });
    assert!(srv.server.list_holds("s1").is_empty());
    client.shutdown();
    srv.server.shutdown();
    let _ = session.join();
}

#[test]
fn inbound_ledger_threshold_hold_redetect_discard_and_confirm() {
    // Manifest > 500 => 20% threshold; 600 entries => 120.
    let dir = tmp_dir("inbound");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    seed_files(&root, 600);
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
    let entries: Vec<TombstoneDto> = (0..120)
        .map(|i| tomb(&format!("f{i:04}.txt"), 5_000_000_000_000 + i as u64))
        .collect();
    let conn = connect(&srv.addr, &id_dir);
    hello_ok(&conn, "alice");
    bind(&conn, "Docs", None).unwrap();
    let _server_ledger = exchange_ledger(&conn, entries.clone());
    let first_id = match recv(&conn) {
        Message::TripwireHold { hold_id: hid, count } => {
            assert_eq!(count, 120);
            assert!(hid.starts_with("inbound-ledger-"));
            assert!(engine.ledger_snapshot().iter().all(|(p, _)| !entries.iter().any(|e| &e.path == p)));
            let holds = srv.server.list_holds("s1");
            assert_eq!(holds.len(), 1);
            assert_eq!(holds[0].origin, HoldOrigin::InboundLedger);
            assert_eq!(holds[0].hold_id, hid);
            assert_eq!(holds[0].bound_user.as_deref(), Some("alice"));
            hid
        }
        other => panic!("expected TripwireHold, got {other:?}"),
    };

    // Reconnect while the hold is still active reuses the same server id.
    let conn2 = connect(&srv.addr, &id_dir);
    hello_ok(&conn2, "alice2");
    bind(&conn2, "Docs", None).unwrap();
    let _ = exchange_ledger(&conn2, entries.clone());
    match recv(&conn2) {
        Message::TripwireHold { hold_id: hid2, count } => {
            assert_eq!(count, 120);
            assert_eq!(hid2, first_id, "active reconnect reuses server hold id");
            // Resolve while conn2 is still handshaking: keep resolved state
            // for one delivery to the target device.
            srv.server
                .resolve_hold("s1", &hid2, HoldDecision::Discard)
                .unwrap();
            // Third connection receives the resolved discard once with chunked
            // paths, then the record expires.
            let conn3 = connect(&srv.addr, &id_dir);
            hello_ok(&conn3, "alice3");
            bind(&conn3, "Docs", None).unwrap();
            let _ = exchange_ledger(&conn3, entries.clone());
            let mut chunks = Vec::new();
            loop {
                match recv(&conn3) {
                    Message::TripwireResolved {
                        hold_id,
                        discard,
                        paths,
                        done,
                    } => {
                        assert_eq!(hold_id, hid2);
                        assert!(discard);
                        chunks.push((paths.len(), done));
                        if done {
                            break;
                        }
                    }
                    Message::PermissionDenied { .. } => continue,
                    other => panic!("unexpected {other:?}"),
                }
            }
            assert_eq!(chunks, vec![(120, true)]);
            assert!(engine
                .ledger_snapshot()
                .iter()
                .all(|(p, _)| !entries.iter().any(|e| &e.path == p)));
            assert!(srv
                .server
                .holds_handle()
                .lock()
                .resolved_undelivered("s1", &fp)
                .is_empty());
            conn3.shutdown();
        }
        other => panic!("expected re-detected TripwireHold, got {other:?}"),
    }
    conn.shutdown();
    conn2.shutdown();

    // Confirm path: inbound ledger entries propagate normally; alive entries
    // are not counted and sync even when a hold is active.
    let dir2 = tmp_dir("inbound_confirm");
    let root2 = make_share_root(&dir2, "root", "s1", MarkerState::Bound);
    seed_files(&root2, 120);
    let (id_dir2, fp2) = make_identity(&dir2, "id");
    let srv2 = start_server(
        &dir2,
        vec![share_def("s1", "Docs", &root2)],
        vec![grant("s1", "alice", "editor", "")],
        |kc| allow_client(kc, &fp2, Some("alice")),
        None,
    );
    let e2 = srv2.engines["s1"].clone();
    e2.scan().unwrap();
    let deletes: Vec<TombstoneDto> = (0..100)
        .map(|i| tomb(&format!("f{i:04}.txt"), 5_000_000_000_000 + i as u64))
        .collect();
    let alive = TombstoneDto {
        path: PathBuf::from("f0100.txt"),
        deleted_at_ms: 5_000_000_000_500,
        deleter_node: String::new(),
        prev_hash: None,
        prev_mtime_ms: None,
        alive: true,
    };
    let conn = connect(&srv2.addr, &id_dir2);
    hello_ok(&conn, "alice");
    bind(&conn, "Docs", None).unwrap();
    let mut all = vec![alive.clone()];
    all.extend(deletes.clone());
    let _ = exchange_ledger(&conn, all);
    match recv(&conn) {
        Message::TripwireHold { hold_id, count } => {
            assert_eq!(count, 100, "alive records must not be counted");
            // Alive entry merged even while deletes are held.
            assert!(e2.ledger_snapshot().alive_since(Path::new("f0100.txt")) > 0);
            assert!(!e2.ledger_snapshot().contains(Path::new("f0000.txt")));
            srv2.server
                .resolve_hold("s1", &hold_id, HoldDecision::Confirm)
                .unwrap();
            let snap = e2.ledger_snapshot();
            assert!(deletes.iter().all(|d| snap.contains(&d.path)));
            assert!(srv2.server.list_holds("s1").is_empty());
        }
        other => panic!("expected TripwireHold, got {other:?}"),
    }
    conn.shutdown();
}

#[test]
fn inbound_ledger_echo_below_threshold_does_not_trip() {
    let dir = tmp_dir("inbound_echo");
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
    let e = srv.engines["s1"].clone();
    e.scan().unwrap();
    // Existing server tombstones echoed by client must not count as new.
    let mut echo = Vec::new();
    for i in 0..110 {
        let p = format!("echo{i:03}.txt");
        e.record_delete(PathBuf::from(&p), 5_000_000_000_000 + i as u64, "srv", None, None);
        echo.push(tomb(&p, 5_000_000_000_000 + i as u64));
    }
    let conn = connect(&srv.addr, &id_dir);
    hello_ok(&conn, "alice");
    bind(&conn, "Docs", None).unwrap();
    let _ = exchange_ledger(&conn, echo);
    // Deterministic protocol round trip through the rest of initial sync:
    // echoed existing tombstones below threshold must not produce a hold.
    conn.send(&Message::ManifestExchange(Manifest {
        files: HashMap::new(),
        node_id: "alice".into(),
    }))
    .unwrap();
    loop {
        match recv(&conn) {
            Message::SyncComplete => break,
            Message::TripwireHold { .. } => {
                panic!("echoed existing tombstones below threshold must not trip")
            }
            Message::ManifestExchange(_)
            | Message::Bundle(_)
            | Message::LargeFileStart { .. }
            | Message::LargeFileChunk { .. }
            | Message::LargeFileEnd { .. }
            | Message::Delete { .. }
            | Message::Rename { .. }
            | Message::PermissionDenied { .. }
            | Message::AccessChanged { .. }
            | Message::TripwireResolved { .. } => {}
            other => panic!("unexpected initial-sync frame: {other:?}"),
        }
    }
    conn.send(&Message::SyncComplete).unwrap();
    assert!(srv.server.list_holds("s1").is_empty());
    conn.shutdown();
}

#[test]
fn sender_retains_tombstones_and_backs_off_on_inbound_hold() {
    let dir = tmp_dir("sender_hold");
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
    let e = srv.engines["s1"].clone();
    e.scan().unwrap();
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
    let cli_engine = Arc::new(SyncEngine::new(local.clone(), "cli-sender".into(), no_ex()));
    // 100 tombstones on the client ledger -> inbound hold.
    let mut paths = Vec::new();
    for i in 0..100 {
        let p = format!("f{i:04}.txt");
        cli_engine.record_delete(
            PathBuf::from(&p),
            5_000_000_000_000 + i as u64,
            "cli-sender",
            None,
            None,
        );
        paths.push(PathBuf::from(p));
    }
    let client = Arc::new(Client::new_standalone(
        cli_engine.clone(),
        srv.addr.clone(),
        id_dir.clone(),
        None,
    ));
    client.set_share_binding("Docs", Some("s1".into()));
    let mut timing = bytehive_filesync::client::RunTiming::default();
    timing.hold_backoff = Duration::from_millis(150);
    timing.offline_backoff = Duration::from_millis(150);
    client.set_timing(timing);
    let cli = client.clone();
    thread::spawn(move || cli.run());

    wait_until("client waiting hold", Duration::from_secs(8), || {
        matches!(client.status().status, ClientShareStatus::WaitingAdmin { .. })
    });
    wait_until("hold registered", Duration::from_secs(5), || {
        !srv.server.list_holds("s1").is_empty()
    });
    // Sender retains its tombstones.
    let snap = cli_engine.ledger_snapshot();
    assert!(paths.iter().all(|p| snap.contains(p)));
    // Backoff re-sends on reconnect (hold remains active, same hold id).
    let hold_id_1 = srv.server.list_holds("s1")[0].hold_id.clone();
    wait_until("reconnect re-detected same hold", Duration::from_secs(5), || {
        srv.server.list_holds("s1").len() == 1
            && srv.server.list_holds("s1")[0].hold_id == hold_id_1
            && srv.server.connected_peers("s1") == 0
            && client.status().status != ClientShareStatus::Online
    });
    assert!(paths.iter().all(|p| snap.contains(p)));
    client.shutdown();
    srv.server.shutdown();
}

#[test]
fn holds_http_endpoints_admin_only_and_resolve() {
    let dir = tmp_dir("holds_http");
    let root = dir.join("root");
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
    let cfg_path = dir.join("config.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "[framework]\nhttp_addr = \"127.0.0.1:0\"\n\n\
             [apps.filesync]\nmode = \"server\"\nbind_addr = \"127.0.0.1:0\"\n\n\
             [[shares]]\nid = \"s1\"\nname = \"Docs\"\npath = {:?}\nowner = \"admin\"\n\n\
             [[grants]]\nshare_id = \"s1\"\nprincipal_type = \"user\"\nprincipal = \"alice\"\nrole = \"editor\"\nprefix = \"\"\n",
            root.display().to_string()
        ),
    )
    .unwrap();
    let cfg = FrameworkConfig::load(&cfg_path).unwrap();
    let shares = ShareStore::from_config(&cfg, None);
    let (_tx, rx) = crossbeam_channel::unbounded::<()>();
    let ctx = AppContext {
        bus: MessageBus::new(),
        config: cfg.app_config("filesync"),
        shutdown: rx,
        auth_service: UserStore::empty(),
        config_path: cfg_path.clone(),
        shares,
    };
    let app = FileSyncApp::new();
    app.start(ctx).unwrap();

    let admin = Some(AuthContext {
        username: "admin".into(),
        display_name: "admin".into(),
        groups: vec![GROUP_ADMIN.into(), "user".into()],
        method: AuthMethod::Session,
    });
    let alice = Some(AuthContext {
        username: "alice".into(),
        display_name: "alice".into(),
        groups: vec!["user".into()],
        method: AuthMethod::Session,
    });
    let req = |method: &str, path: &str, body: Vec<u8>, auth: Option<AuthContext>| HttpRequest {
        method: method.into(),
        path: format!("/api/filesync{path}"),
        query: String::new(),
        headers: HashMap::new(),
        body,
        auth,
    };
    let body_json = |r: &HttpResponse| -> serde_json::Value {
        serde_json::from_slice(&r.body).unwrap_or(serde_json::Value::Null)
    };

    // Wait for initial async scan to populate manifest (30 files).
    wait_until("app initial scan", Duration::from_secs(10), || {
        let r = app
            .handle_http(&req("GET", "/status", vec![], admin.clone()))
            .unwrap();
        body_json(&r)["file_count"].as_u64() == Some(30)
    });
    for i in 0..20 {
        std::fs::remove_file(root.join(format!("f{i:04}.txt"))).unwrap();
    }
    let r = app
        .handle_http(&req("POST", "/rescan", vec![], admin.clone()))
        .unwrap();
    assert_eq!(r.status, 200);
    let j = body_json(&r);
    let hold_id = j["hold_id"].as_str().expect("hold_id in rescan response").to_string();

    // Non-admin / unauth cannot list or resolve.
    let r = app
        .handle_http(&req("GET", "/spaces/s1/holds", vec![], alice.clone()))
        .unwrap();
    assert_eq!(r.status, 403);
    let r = app
        .handle_http(&req("GET", "/spaces/s1/holds", vec![], None))
        .unwrap();
    assert_eq!(r.status, 401);
    let r = app
        .handle_http(&req(
            "POST",
            &format!("/spaces/s1/holds/{hold_id}"),
            br#"{"decision":"confirm"}"#.to_vec(),
            alice.clone(),
        ))
        .unwrap();
    assert_eq!(r.status, 403);

    // Admin list shows origin/device/user/count/sample.
    let r = app
        .handle_http(&req("GET", "/spaces/s1/holds", vec![], admin.clone()))
        .unwrap();
    assert_eq!(r.status, 200);
    let list = body_json(&r);
    let holds = list["holds"].as_array().unwrap();
    assert_eq!(holds.len(), 1);
    assert_eq!(holds[0]["origin"], "server-rescan");
    assert_eq!(holds[0]["count"], 20);
    assert_eq!(holds[0]["share_id"], "s1");
    assert!(holds[0]["sample"].as_array().unwrap().len() <= SAMPLE_MAX);
    assert!(holds[0]["device"].is_string() || holds[0]["device"].is_null());
    assert_eq!(holds[0]["hold_id"], hold_id);

    // Invalid decision rejected; valid discard resolves and clears list.
    let r = app
        .handle_http(&req(
            "POST",
            &format!("/spaces/s1/holds/{hold_id}"),
            br#"{"decision":"bogus"}"#.to_vec(),
            admin.clone(),
        ))
        .unwrap();
    assert_eq!(r.status, 400);
    let r = app
        .handle_http(&req(
            "POST",
            &format!("/spaces/s1/holds/{hold_id}"),
            br#"{"decision":"discard"}"#.to_vec(),
            admin.clone(),
        ))
        .unwrap();
    assert_eq!(r.status, 200);
    let j = body_json(&r);
    assert_eq!(j["decision"], "discard");
    let r = app
        .handle_http(&req("GET", "/spaces/s1/holds", vec![], admin.clone()))
        .unwrap();
    assert_eq!(body_json(&r)["holds"].as_array().unwrap().len(), 0);
    app.stop();
}

fn raw_live_conn(srv: &TestServer, id_dir: &Path, node: &str) -> Connection {
    let conn = connect(&srv.addr, id_dir);
    hello_ok(&conn, node);
    bind(&conn, "Docs", None).unwrap();
    exchange_ledger(&conn, vec![]);
    finish_to_live(&conn, node);
    conn
}

fn drain_delete_contains(conn: &Connection, want: &Path, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(m) = try_recv(conn, Duration::from_millis(100)) {
            if let Message::Delete { paths, .. } = m {
                if paths.iter().any(|p| p == want) {
                    return true;
                }
            }
        }
    }
    false
}

#[test]
fn incoming_delete_covered_by_any_active_hold_is_absorbed_not_applied() {
    let dir = tmp_dir("held_any_delete");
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
    for i in 0..20 {
        std::fs::remove_file(root.join(format!("f{i:04}.txt"))).unwrap();
    }
    engine.scan_ignoring_live_delete_tags().unwrap();
    let report = engine.take_scan_report().unwrap();
    let rec = srv.server.check_scan_report("s1", &report).unwrap();
    assert_eq!(rec.origin, HoldOrigin::ServerRescan);

    // Recreate one held path so applying the incoming Delete would be visible.
    std::fs::write(root.join("f0000.txt"), b"recreated during hold").unwrap();
    engine.scan().unwrap();
    assert!(engine.get_manifest().files.contains_key(Path::new("f0000.txt")));

    let conn_a = raw_live_conn(&srv, &id_a, "alice");
    let conn_b = raw_live_conn(&srv, &id_b, "bob");
    wait_until("both peers live", Duration::from_secs(4), || {
        srv.server.connected_peers("s1") >= 2
    });
    let newer = now_ms() + 1_000;
    conn_a
        .send(&Message::Delete {
            paths: vec![PathBuf::from("f0000.txt")],
            deleted_at_ms: newer,
            deleter: "alice".into(),
        })
        .unwrap();
    wait_until("server-rescan hold absorbs delete", Duration::from_secs(4), || {
        let reg = srv.server.holds_handle();
        let reg = reg.lock();
        reg.get(&rec.hold_id)
            .map(|h| {
                h.held_deletes
                    .iter()
                    .any(|(paths, stamp, _)| paths.contains(&PathBuf::from("f0000.txt")) && *stamp == newer)
            })
            .unwrap_or(false)
    });
    assert!(
        root.join("f0000.txt").exists(),
        "held incoming delete must not be applied"
    );
    assert!(engine.get_manifest().files.contains_key(Path::new("f0000.txt")));
    assert!(
        !drain_delete_contains(&conn_b, Path::new("f0000.txt"), Duration::from_millis(400)),
        "held incoming delete must not be broadcast"
    );
    let persisted = load_share(&root, "s1").unwrap();
    let p = persisted.iter().find(|h| h.hold_id == rec.hold_id).unwrap();
    assert!(p
        .held_deletes
        .iter()
        .any(|(paths, stamp, _)| paths.contains(&PathBuf::from("f0000.txt")) && *stamp == newer));
    conn_a.shutdown();
    conn_b.shutdown();
}

#[test]
fn ledger_delete_for_held_path_is_absorbed_with_newest_stamp_and_confirm_uses_it() {
    let dir = tmp_dir("held_ledger_merge");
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
    for i in 0..20 {
        std::fs::remove_file(root.join(format!("f{i:04}.txt"))).unwrap();
    }
    engine.scan_ignoring_live_delete_tags().unwrap();
    let report = engine.take_scan_report().unwrap();
    let rec = srv.server.check_scan_report("s1", &report).unwrap();
    let held_stamp = engine
        .ledger_snapshot()
        .get_including_held(Path::new("f0000.txt"))
        .unwrap()
        .deleted_at_ms;
    let newer = held_stamp + 1_000;

    let conn = connect(&srv.addr, &id_dir);
    hello_ok(&conn, "alice");
    bind(&conn, "Docs", None).unwrap();
    let _ = exchange_ledger(&conn, vec![tomb("f0000.txt", newer)]);
    // Active-hold absorption notifies the connection once.
    match recv(&conn) {
        Message::TripwireHold { hold_id, .. } => assert_eq!(hold_id, rec.hold_id),
        other => panic!("expected TripwireHold, got {other:?}"),
    }
    let held = srv
        .server
        .holds_handle()
        .lock()
        .get(&rec.hold_id)
        .cloned()
        .unwrap();
    assert!(held
        .held_deletes
        .iter()
        .any(|(paths, stamp, _)| paths.contains(&PathBuf::from("f0000.txt")) && *stamp == newer));
    assert!(held.ledger_entries.iter().any(|e| {
        e.path == PathBuf::from("f0000.txt") && e.deleted_at_ms == newer
    }));
    let snap = engine.ledger_snapshot();
    let t = snap.get_including_held(Path::new("f0000.txt")).unwrap();
    assert_eq!(t.origin, TombstoneOrigin::Held);
    assert_eq!(t.deleted_at_ms, newer, "newest held stamp stored");
    assert!(!snap.contains(Path::new("f0000.txt")), "held tombstone stays hidden");
    let persisted = load_share(&root, "s1").unwrap();
    assert!(persisted
        .iter()
        .find(|h| h.hold_id == rec.hold_id)
        .unwrap()
        .ledger_entries
        .iter()
        .any(|e| e.path == PathBuf::from("f0000.txt") && e.deleted_at_ms == newer));

    srv.server
        .resolve_hold("s1", &rec.hold_id, HoldDecision::Confirm)
        .unwrap();
    let snap = engine.ledger_snapshot();
    let t = snap
        .get(Path::new("f0000.txt"))
        .expect("confirmed tombstone visible as Other");
    assert_eq!(t.origin, TombstoneOrigin::Other);
    assert_eq!(t.deleted_at_ms, newer);
    assert!(!engine.is_path_held(Path::new("f0000.txt")));
    conn.shutdown();
}

#[test]
fn server_rescan_confirm_applies_recreated_file_broadcast_and_revokes_grants() {
    let dir = tmp_dir("srv_confirm_apply");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    std::fs::create_dir_all(root.join("docs")).unwrap();
    for i in 0..30 {
        std::fs::write(
            root.join(format!("docs/f{i:04}.txt")),
            format!("content-{i}"),
        )
        .unwrap();
    }
    let (id_dir, fp) = make_identity(&dir, "id");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![
            grant("s1", "alice", "editor", ""),
            grant("s1", "bob", "viewer", "docs/f0000.txt"),
        ],
        |kc| allow_client(kc, &fp, Some("alice")),
        None,
    );
    let engine = srv.engines["s1"].clone();
    engine.scan().unwrap();
    let conn = raw_live_conn(&srv, &id_dir, "alice");
    wait_until("peer live", Duration::from_secs(4), || {
        srv.server.connected_peers("s1") >= 1
    });
    for i in 0..20 {
        std::fs::remove_file(root.join(format!("docs/f{i:04}.txt"))).unwrap();
    }
    engine.scan_ignoring_live_delete_tags().unwrap();
    let report = engine.take_scan_report().unwrap();
    let rec = srv.server.check_scan_report("s1", &report).unwrap();
    assert_eq!(rec.origin, HoldOrigin::ServerRescan);

    // Recreate one file during the hold; it is on disk and in the manifest.
    std::fs::write(root.join("docs/f0000.txt"), b"recreated during hold").unwrap();
    engine.scan().unwrap();
    assert!(engine.get_manifest().files.contains_key(Path::new("docs/f0000.txt")));

    srv.server
        .resolve_hold("s1", &rec.hold_id, HoldDecision::Confirm)
        .unwrap();
    assert!(
        !root.join("docs/f0000.txt").exists(),
        "confirm must apply deletion locally to recreated file"
    );
    assert!(
        !engine.get_manifest().files.contains_key(Path::new("docs/f0000.txt")),
        "confirm must update manifest"
    );
    assert!(!engine.is_path_held(Path::new("docs/f0000.txt")));
    let snap = engine.ledger_snapshot();
    let t = snap
        .get(Path::new("docs/f0000.txt"))
        .expect("released tombstone visible");
    assert_eq!(t.origin, TombstoneOrigin::Other);
    assert!(snap.contains(Path::new("docs/f0001.txt")));
    assert!(
        drain_delete_contains(&conn, Path::new("docs/f0000.txt"), Duration::from_secs(4)),
        "confirm must broadcast Delete"
    );
    assert!(
        !srv.shares
            .grants_for_share("s1")
            .iter()
            .any(|g| g.principal == "bob" && g.prefix == "docs/f0000.txt"),
        "confirm must revoke grants under deleted paths"
    );
    assert!(srv.server.list_holds("s1").is_empty());
    conn.shutdown();
}

#[test]
fn server_rescan_discard_keeps_recreated_file() {
    let dir = tmp_dir("srv_discard_keeps_recreated");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    std::fs::create_dir_all(root.join("docs")).unwrap();
    for i in 0..30 {
        std::fs::write(
            root.join(format!("docs/f{i:04}.txt")),
            format!("content-{i}"),
        )
        .unwrap();
    }
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |_kc| {},
        None,
    );
    let engine = srv.engines["s1"].clone();
    engine.scan().unwrap();
    for i in 0..20 {
        std::fs::remove_file(root.join(format!("docs/f{i:04}.txt"))).unwrap();
    }
    engine.scan_ignoring_live_delete_tags().unwrap();
    let report = engine.take_scan_report().unwrap();
    let rec = srv.server.check_scan_report("s1", &report).unwrap();
    std::fs::write(root.join("docs/f0000.txt"), b"kept after discard").unwrap();
    engine.scan().unwrap();
    srv.server
        .resolve_hold("s1", &rec.hold_id, HoldDecision::Discard)
        .unwrap();
    assert_eq!(
        std::fs::read(root.join("docs/f0000.txt")).unwrap(),
        b"kept after discard",
        "discard must keep recreated file"
    );
    engine.scan().unwrap();
    assert!(engine.get_manifest().files.contains_key(Path::new("docs/f0000.txt")));
    assert!(srv.server.list_holds("s1").is_empty());
}

#[test]
fn restarted_client_replays_undelivered_discard_and_clears_state() {
    let dir = tmp_dir("client_restart_discard");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    seed_files(&root, 3);
    let (id_dir, fp) = make_identity(&dir, "id");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |kc| allow_client(kc, &fp, Some("alice")),
        None,
    );
    srv.engines["s1"].clone().scan().unwrap();
    let hold_paths = vec![PathBuf::from("f0000.txt"), PathBuf::from("f0001.txt")];
    let hold_id = {
        let reg = srv.server.holds_handle();
        let mut reg = reg.lock();
        reg.register_inbound_hold(
            "s1",
            &fp,
            Some("restart-cli".into()),
            Some("alice".into()),
            hold_paths.clone(),
            2,
            sample_of(&hold_paths),
            now_ms(),
        )
        .hold_id
    };
    srv.server
        .resolve_hold("s1", &hold_id, HoldDecision::Discard)
        .unwrap();
    assert_eq!(
        srv.server
            .holds_handle()
            .lock()
            .resolved_undelivered("s1", &fp)
            .len(),
        1
    );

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
    // Simulate prior client process writing ledger tombstones and journal
    // deletes, then restarting before the discard resolution was delivered.
    {
        let engine = SyncEngine::new(local.clone(), "restart-cli".into(), no_ex());
        for (i, p) in hold_paths.iter().enumerate() {
            engine.record_delete(
                p.clone(),
                5_000_000_000_000 + i as u64,
                "restart-cli",
                None,
                None,
            );
            engine
                .journal()
                .delete(p.clone(), 5_000_000_000_000 + i as u64)
                .unwrap();
        }
    }
    let engine = Arc::new(SyncEngine::new(local.clone(), "restart-cli".into(), no_ex()));
    assert!(hold_paths
        .iter()
        .all(|p| engine.ledger_snapshot().contains(p)));
    assert_eq!(engine.journal().snapshot().len(), 2);
    let client = Arc::new(Client::new_standalone(
        engine.clone(),
        srv.addr.clone(),
        id_dir,
        None,
    ));
    client.set_share_binding("Docs", Some("s1".into()));
    let mut timing = bytehive_filesync::client::RunTiming::default();
    timing.hold_backoff = Duration::from_millis(150);
    timing.offline_backoff = Duration::from_millis(150);
    client.set_timing(timing);
    let cli = Arc::clone(&client);
    let handle = thread::spawn(move || {
        cli.run();
    });

    wait_until("replayed discard clears journal/ledger", Duration::from_secs(12), || {
        engine.journal().is_empty()
            && hold_paths
                .iter()
                .all(|p| !engine.ledger_snapshot().contains(p))
    });
    assert!(
        !matches!(
            client.status().status,
            ClientShareStatus::WaitingAdmin { .. }
        ),
        "held state must not be stuck: {:?}",
        client.status().status
    );
    wait_until("resolved hold delivered/expired", Duration::from_secs(5), || {
        srv.server
            .holds_handle()
            .lock()
            .resolved_undelivered("s1", &fp)
            .is_empty()
    });
    assert!(srv.server.list_holds("s1").is_empty());
    client.shutdown();
    srv.server.shutdown();
    let _ = handle.join();
}
