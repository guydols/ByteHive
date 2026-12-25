#![cfg(target_os = "linux")]

//! Runtime tests: revoked ShareList poll + Retry re-arm, offline
//! timing defaults, GUI SyncManager multiple engines + statuses/adopt/retry,
//! ShareList picker fetch, server rescan/inbound hold re-detection after
//! restart, and client mode has no hold resolution surface.

mod test_support;
use test_support::*;

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use bytehive_core::app::{App, AppContext};
use bytehive_core::config::FrameworkConfig;
use bytehive_core::http::HttpRequest;
use bytehive_core::safefs::{write_marker, MarkerState, ShareMarker};
use bytehive_core::shares::{Role, ShareStore};
use bytehive_core::users::{AuthContext, AuthMethod, UserStore, GROUP_ADMIN};
use bytehive_core::MessageBus;
use bytehive_filesync::app::build_client_tls_config;
use bytehive_filesync::client::{fetch_share_list, Client, ClientShareStatus, RunTiming};
use bytehive_filesync::exclusions::{ExclusionConfig, Exclusions};
use bytehive_filesync::gui::config::{GuiConfig, GuiShareConfig};
use bytehive_filesync::gui::manager::SyncManager;
use bytehive_filesync::gui::state::new_shared_state;
use bytehive_filesync::known_hosts::KnownClients;
use bytehive_filesync::protocol::Message;
use bytehive_filesync::sync_engine::SyncEngine;
use bytehive_filesync::tripwire::{
    client_ref, trips, HoldOrigin,
};
use bytehive_filesync::FileSyncApp;

fn no_ex() -> Arc<Exclusions> {
    Arc::new(Exclusions::compile(&ExclusionConfig::default()))
}

fn seed_files(root: &std::path::Path, n: usize) {
    std::fs::create_dir_all(root).unwrap();
    for i in 0..n {
        std::fs::write(root.join(format!("f{i:04}.txt")), format!("content-{i}")).unwrap();
    }
}

#[test]
fn offline_backoff_default_is_30s() {
    let t = RunTiming::default();
    assert_eq!(t.offline_backoff, Duration::from_secs(30));
    assert!(t.revoked_poll >= Duration::from_secs(5));
    assert!(t.hold_backoff > Duration::ZERO);
    assert!(t.adopt_poll > Duration::ZERO);
}

#[test]
fn revoke_stops_sync_polls_share_list_and_retry_rearms() {
    let dir = tmp_dir("revoke_rearm");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    std::fs::write(root.join("a.txt"), b"a").unwrap();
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
    let engine = Arc::new(SyncEngine::new(local, "cli-rev".into(), no_ex()));
    let client = Arc::new(Client::new_standalone(
        engine,
        srv.addr.clone(),
        id_dir.clone(),
        None,
    ));
    client.set_share_binding("Docs", Some("s1".into()));
    let mut timing = RunTiming::default();
    timing.revoked_poll = Duration::from_millis(100);
    timing.offline_backoff = Duration::from_millis(100);
    timing.hold_backoff = Duration::from_millis(100);
    timing.adopt_poll = Duration::from_millis(100);
    client.set_timing(timing);
    let cli = client.clone();
    thread::spawn(move || cli.run());
    wait_until("initial online", Duration::from_secs(8), || {
        srv.server.connected_peers("s1") >= 1
    });

    // Revoke: status Revoked, peer disconnected, no tight reconnect loop.
    srv.shares
        .remove_grant("s1", "user", "alice", "")
        .unwrap();
    srv.server.recompute_access("s1");
    wait_until("revoked status", Duration::from_secs(6), || {
        client.status().status == ClientShareStatus::Revoked
    });
    assert_eq!(srv.server.connected_peers("s1"), 0);
    // Deterministic evidence that the revoked ShareList poll ran while the
    // share stayed revoked: every poll connection sends Hello, which updates
    // the server's persisted known-client last_seen_ms. Wait for that update,
    // then confirm the client is still stopped with zero connected peers.
    let kc_path = srv.dir.join("known_clients.toml");
    let last_seen = |path: &std::path::Path| -> Option<u64> {
        KnownClients::load_from_config(path)
            .list()
            .iter()
            .find(|c| c.fingerprint == fp)
            .map(|c| c.last_seen_ms)
    };
    let seen_before = last_seen(&kc_path).expect("known client entry");
    wait_until("revoked ShareList poll observed", Duration::from_secs(4), || {
        last_seen(&kc_path).is_some_and(|seen| seen > seen_before)
    });
    assert_eq!(
        client.status().status,
        ClientShareStatus::Revoked,
        "revoked state must stay stopped while ShareList stays empty"
    );
    assert_eq!(srv.server.connected_peers("s1"), 0);

    // ShareList poll sees the share again and re-arms automatically.
    srv.shares
        .add_grant("s1", "user", "alice", Role::Editor, "")
        .unwrap();
    wait_until("auto re-arm after ShareList visible", Duration::from_secs(8), || {
        srv.server.connected_peers("s1") >= 1
    });

    // Retry re-arms immediately even with a long poll interval.
    let mut slow = RunTiming::default();
    slow.revoked_poll = Duration::from_secs(30);
    slow.offline_backoff = Duration::from_secs(30);
    slow.hold_backoff = Duration::from_secs(30);
    slow.adopt_poll = Duration::from_secs(30);
    client.set_timing(slow);
    srv.shares
        .remove_grant("s1", "user", "alice", "")
        .unwrap();
    srv.server.recompute_access("s1");
    wait_until("revoked again", Duration::from_secs(6), || {
        client.status().status == ClientShareStatus::Revoked
    });
    srv.shares
        .add_grant("s1", "user", "alice", Role::Editor, "")
        .unwrap();
    client.retry();
    wait_until("retry re-arm", Duration::from_secs(4), || {
        srv.server.connected_peers("s1") >= 1
    });

    client.shutdown();
    srv.server.shutdown();
}

#[test]
fn fetch_share_list_for_picker_and_visibility() {
    let dir = tmp_dir("sharelist_fetch");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    let (id_alice, fp_alice) = make_identity(&dir, "alice");
    let (id_bob, fp_bob) = make_identity(&dir, "bob");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |kc| {
            allow_client(kc, &fp_alice, Some("alice"));
            allow_client(kc, &fp_bob, Some("bob"));
        },
        None,
    );
    let tls = build_client_tls_config(&id_alice).unwrap();
    let shares = fetch_share_list(&srv.addr, &id_alice, tls, "picker-a").unwrap();
    assert_eq!(shares.len(), 1);
    assert_eq!(shares[0].id, "s1");
    assert_eq!(shares[0].name, "Docs");
    assert_eq!(shares[0].role, Role::Editor);

    // Zero-share/revoked approved fingerprint sees an empty visible list.
    let tls_b = build_client_tls_config(&id_bob).unwrap();
    let shares_b = fetch_share_list(&srv.addr, &id_bob, tls_b, "picker-b").unwrap();
    assert!(shares_b.is_empty());
}

#[test]
fn gui_manager_multiple_engines_statuses_adopt_and_retry() {
    let dir = tmp_dir("gui_manager");
    let a = dir.join("a");
    let b = dir.join("b");
    std::fs::create_dir_all(&a).unwrap();
    std::fs::create_dir_all(&b).unwrap();
    std::fs::create_dir_all(a.join(".bh_filesync")).unwrap();
    std::fs::create_dir_all(b.join(".bh_filesync")).unwrap();
    write_marker(
        &a,
        &ShareMarker {
            share_id: "s1".into(),
            state: MarkerState::Bound,
        },
    )
    .unwrap();
    // b has no marker -> NeedsAdopt.
    let state = new_shared_state();
    let manager = SyncManager::new(state.clone());
    let cfg = GuiConfig {
        shares: vec![
            GuiShareConfig {
                name: "Docs".into(),
                server_addr: "127.0.0.1:1".into(),
                local: a,
                share_id: "s1".into(),
                adopt: false,
            },
            GuiShareConfig {
                name: "Media".into(),
                server_addr: "127.0.0.1:1".into(),
                local: b,
                share_id: String::new(),
                adopt: false,
            },
        ],
        exclude_patterns: vec![],
        exclude_regex: vec![],
        log_level: None,
        server_url: String::new(),
    };
    manager.start(cfg);
    let mut names = manager.engine_names();
    names.sort();
    assert_eq!(names, vec!["Docs".to_string(), "Media".to_string()]);
    assert!(manager.engine_for("Docs").is_some());
    assert!(manager.engine_for("Media").is_some());
    assert!(manager.engine_for("Nope").is_none());
    manager.refresh_share_statuses();
    wait_until("share statuses populated", Duration::from_secs(3), || {
        state.read().shares.len() == 2
    });
    assert_eq!(state.read().shares.len(), 2);
    assert!(state
        .read()
        .shares
        .iter()
        .any(|s| s.name == "Docs" && !s.local.is_empty()));

    // Adopt / retry buttons through the manager.
    assert!(manager.adopt_share("Docs"));
    assert!(manager.retry_share("Media"));
    assert!(!manager.adopt_share("Missing"));
    assert!(!manager.retry_share("Missing"));
    let docs_logs = manager
        .state_for("Docs")
        .expect("Docs state")
        .read()
        .log
        .entries()
        .join("\n");
    assert!(docs_logs.contains("Adopt requested"), "logs: {docs_logs}");
    let media_logs = manager
        .state_for("Media")
        .expect("Media state")
        .read()
        .log
        .entries()
        .join("\n");
    assert!(media_logs.contains("Retry requested"), "logs: {media_logs}");
    manager.stop();
}

#[test]
fn client_mode_app_status_and_no_hold_resolve_surface() {
    let dir = tmp_dir("client_app_http");
    let local = dir.join("local");
    std::fs::create_dir_all(local.join(".bh_filesync")).unwrap();
    write_marker(
        &local,
        &ShareMarker {
            share_id: "s1".into(),
            state: MarkerState::Bound,
        },
    )
    .unwrap();
    let cfg_path = dir.join("config.toml");
    std::fs::write(
        &cfg_path,
        format!(
            r#"[framework]
http_addr = "127.0.0.1:0"

[apps.filesync]
mode = "client"

[[apps.filesync.shares]]
name = "Docs"
server_addr = "127.0.0.1:1"
local = {:?}
share_id = "s1"
adopt = false
"#,
            local.display().to_string()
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
    let req = |method: &str, sub: &str| HttpRequest {
        method: method.into(),
        path: format!("/api/filesync{sub}"),
        query: String::new(),
        headers: HashMap::new(),
        body: br#"{"decision":"confirm"}"#.to_vec(),
        auth: admin.clone(),
    };
    let r = app.handle_http(&req("GET", "/status")).unwrap();
    assert_eq!(r.status, 200);
    let j: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
    let cs = j["client_shares"].as_array().unwrap();
    assert_eq!(cs.len(), 1);
    assert_eq!(cs[0]["name"], "Docs");
    assert_eq!(cs[0]["share_id"], "s1");
    // Client mode has no resolve UI/API: holds endpoints reject.
    let r = app.handle_http(&req("GET", "/spaces/s1/holds")).unwrap();
    assert_eq!(r.status, 400);
    let r = app
        .handle_http(&req("POST", "/spaces/s1/holds/h1"))
        .unwrap();
    assert_eq!(r.status, 400);
    let r = app.handle_http(&req("POST", "/shares/Docs/retry")).unwrap();
    assert_eq!(r.status, 200);
    app.stop();
}

#[test]
fn server_rescan_hold_is_redetected_after_restart_from_manifest_cache() {
    let dir = tmp_dir("restart_rescan");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    seed_files(&root, 30);
    // First process scans all 30 files, persisting manifest-cache.json.
    {
        let e = SyncEngine::new(root.clone(), "old-srv".into(), no_ex());
        e.scan().unwrap();
    }
    // Delete 20 files while the server is "down".
    let mut deleted = Vec::new();
    for i in 0..20 {
        let name = format!("f{i:04}.txt");
        std::fs::remove_file(root.join(&name)).unwrap();
        deleted.push(PathBuf::from(name));
    }
    // Restarted server: new engine, new Server registry (in-memory holds empty).
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![],
        |_kc| {},
        None,
    );
    let engine = srv.engines["s1"].clone();
    engine.scan().unwrap();
    let report = engine.take_scan_report().unwrap();
    assert_eq!(report.deleted_paths.len(), 20);
    assert!(trips(
        HoldOrigin::ServerRescan,
        report.pre_manifest_entries,
        report.deleted_paths.len() as u64
    ));
    let rec = srv.server.check_scan_report("s1", &report).unwrap();
    assert!(rec.hold_id.starts_with("server-rescan-"));
    assert!(!rec.hold_id.is_empty());
    assert_eq!(rec.origin, HoldOrigin::ServerRescan);
    assert_eq!(rec.paths.len(), deleted.len());
}

#[test]
fn inbound_hold_persisted_across_server_restart_same_hold_id() {
    let dir = tmp_dir("restart_inbound");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    seed_files(&root, 600);
    let (id_dir, fp) = make_identity(&dir, "id");
    let entries: Vec<bytehive_filesync::protocol::TombstoneDto> = (0..120)
        .map(|i| tomb(&format!("f{i:04}.txt"), 5_000_000_000_000 + i as u64))
        .collect();
    let srv1 = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |kc| allow_client(kc, &fp, Some("alice")),
        None,
    );
    srv1.engines["s1"].clone().scan().unwrap();
    let first_id = {
        let conn = connect(&srv1.addr, &id_dir);
        hello_ok(&conn, "alice");
        bind(&conn, "Docs", None).unwrap();
        let _ = exchange_ledger(&conn, entries.clone());
        let hid = match recv(&conn) {
            Message::TripwireHold { hold_id: hid, .. } => hid,
            other => panic!("expected TripwireHold, got {other:?}"),
        };
        assert!(hid.starts_with("inbound-ledger-"));
        conn.shutdown();
        hid
    };
    drop(srv1);
    // Restart: registry is restored from <share_root>/.bh_filesync/holds.json.
    let srv2 = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "alice", "editor", "")],
        |_kc| {},
        None,
    );
    srv2.engines["s1"].clone().scan().unwrap();
    let restored = srv2.server.list_holds("s1");
    assert_eq!(restored.len(), 1, "active hold restored after restart");
    assert_eq!(restored[0].hold_id, first_id);
    assert_eq!(restored[0].origin, HoldOrigin::InboundLedger);
    let conn2 = connect(&srv2.addr, &id_dir);
    hello_ok(&conn2, "alice");
    bind(&conn2, "Docs", None).unwrap();
    let _ = exchange_ledger(&conn2, entries.clone());
    match recv(&conn2) {
        Message::TripwireHold { hold_id: hid, count } => {
            assert_eq!(hid, first_id);
            assert_eq!(count, 120);
        }
        other => panic!("expected re-detected TripwireHold, got {other:?}"),
    }
    conn2.shutdown();
}

#[test]
fn client_rescan_hold_redetected_after_restart_from_ledger() {
    let dir = tmp_dir("restart_client_rescan");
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
    let server_engine = srv.engines["s1"].clone();
    server_engine.scan().unwrap();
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
    // First client process scanned 30 then deleted 20 and persisted Held
    // tombstones + report (simulate via engine state directly).
    let deleted: Vec<PathBuf> = (0..20).map(|i| PathBuf::from(format!("f{i:04}.txt"))).collect();
    let expected_ref = client_ref("s1", &deleted);
    {
        let e = SyncEngine::new(local.clone(), "old-cli".into(), no_ex());
        e.scan().unwrap();
        for p in &deleted {
            std::fs::remove_file(local.join(p)).unwrap();
        }
        let entries: Vec<(PathBuf, Option<String>, Option<u64>)> =
            deleted.iter().map(|p| (p.clone(), None, None)).collect();
        e.record_deletes_batch(
            &entries,
            5_000_000_000_000,
            "old-cli",
            bytehive_filesync::ledger::TombstoneOrigin::Held,
        );
    }
    // Restarted client: new engine loads ledger Held tombstones from disk and
    // reports the same deterministic hold id to the server.
    let engine = Arc::new(SyncEngine::new(local.clone(), "new-cli".into(), no_ex()));
    let client = Arc::new(Client::new_standalone(
        engine.clone(),
        srv.addr.clone(),
        id_dir.clone(),
        None,
    ));
    client.set_share_binding("Docs", Some("s1".into()));
    let cli = client.clone();
    thread::spawn(move || {
        cli.run();
    });
    wait_until("restarted client hold", Duration::from_secs(8), || {
        srv.server.list_holds("s1").iter().any(|h| {
            h.client_ref.as_deref() == Some(expected_ref.as_str())
                && h.origin == HoldOrigin::ClientRescan
        })
    });
    // Held deletes retained in new ledger and still not propagated to server.
    assert_eq!(
        engine
            .tombstone_paths_with_origin(bytehive_filesync::ledger::TombstoneOrigin::Held)
            .len(),
        20
    );
    for p in &deleted {
        assert!(root.join(p).exists());
    }
    client.shutdown();
    srv.server.shutdown();
}
