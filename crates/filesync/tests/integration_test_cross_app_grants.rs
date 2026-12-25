#![cfg(target_os = "linux")]

//! Cross-app item 21: applied sync deletes/renames maintain ShareStore grants
//! (persisted in config) and published filesync events carry share_id.

mod test_support;
use test_support::*;

use bytehive_core::bus::{BusMessage, BusReceiver};
use bytehive_core::config::FrameworkConfig;
use bytehive_core::safefs::MarkerState;
use bytehive_core::shares::ShareStore;
use bytehive_core::users::UserStore;
use bytehive_core::MessageBus;
use bytehive_filesync::app::build_server_tls_config;
use bytehive_filesync::exclusions::{ExclusionConfig, Exclusions};
use bytehive_filesync::ledger::now_ms;
use bytehive_filesync::known_hosts::KnownClients;
use bytehive_filesync::protocol::*;
use bytehive_filesync::server::{Server, ShareRegistry};
use bytehive_filesync::sync_engine::{ScanTripwireReport, SyncEngine};
use bytehive_filesync::transport::Connection;
use bytehive_filesync::tripwire::HoldDecision;
use parking_lot::{Mutex, RwLock};
use std::collections::HashMap;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

fn no_ex() -> Arc<Exclusions> {
    Arc::new(Exclusions::compile(&ExclusionConfig::default()))
}

struct GrantServer {
    _dir: PathBuf,
    root: PathBuf,
    cfg_path: PathBuf,
    server: Arc<Server>,
    shares: Arc<ShareStore>,
    bus: Arc<MessageBus>,
    engine: Arc<SyncEngine>,
    addr: String,
    handle: Option<thread::JoinHandle<()>>,
}

impl Drop for GrantServer {
    fn drop(&mut self) {
        self.server.shutdown();
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn grants_toml(share_id: &str, grants: &[(&str, &str, &str)]) -> String {
    let mut out = String::new();
    for (principal, role, prefix) in grants {
        out.push_str(&format!(
            "[[grants]]\nshare_id = {share_id:?}\nprincipal_type = \"user\"\n\
             principal = {principal:?}\nrole = {role:?}\nprefix = {prefix:?}\n\n"
        ));
    }
    out
}

fn start_grant_server(
    dir: &Path,
    root: &Path,
    share_id: &str,
    grants: &[(&str, &str, &str)],
    clients: &[(&str, Option<&str>)],
) -> GrantServer {
    let cfg_path = dir.join("config.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "[framework]\nhttp_addr = \"127.0.0.1:0\"\n\n\
             [apps.filesync]\nmode = \"server\"\nbind_addr = \"127.0.0.1:0\"\n\n\
             [[shares]]\nid = {share_id:?}\nname = \"Docs\"\npath = {root:?}\nowner = \"admin\"\n\n\
             {}",
            grants_toml(share_id, grants),
            root = root.display().to_string(),
        ),
    )
    .unwrap();
    let cfg = FrameworkConfig::load(&cfg_path).unwrap();
    let shares = ShareStore::from_config(&cfg, Some(cfg_path.clone()));
    let node_id = "test-srv".to_string();
    let engine = Arc::new(SyncEngine::new(root.to_path_buf(), node_id.clone(), no_ex()));
    engine.set_expected_share_id(share_id);
    engine.scan().unwrap();
    let mut map: ShareRegistry = HashMap::new();
    map.insert(share_id.to_string(), Arc::clone(&engine));
    let registry = Arc::new(RwLock::new(map));
    let kc_path = dir.join("known_clients.toml");
    let mut kc = KnownClients::load_from_config(&kc_path);
    for (fp, user) in clients {
        allow_client(&mut kc, fp, *user);
    }
    let known = Arc::new(Mutex::new(kc));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
    let tls_dir = dir.join("tls");
    std::fs::create_dir_all(&tls_dir).unwrap();
    let tls = build_server_tls_config(&tls_dir).unwrap();
    let bus = MessageBus::new();
    let server = Arc::new(Server::new(
        Arc::clone(&registry),
        Arc::clone(&shares),
        UserStore::empty(),
        node_id,
        addr.clone(),
        Arc::clone(&bus),
        Arc::clone(&known),
        tls,
    ));
    let srv = Arc::clone(&server);
    let handle = thread::spawn(move || {
        let _ = srv.run_with_listener(listener);
    });
    GrantServer {
        _dir: dir.to_path_buf(),
        root: root.to_path_buf(),
        cfg_path,
        server,
        shares,
        bus,
        engine,
        addr,
        handle: Some(handle),
    }
}

fn live_conn(srv: &GrantServer, id_dir: &Path, node: &str) -> Connection {
    let conn = connect(&srv.addr, id_dir);
    hello_ok(&conn, node);
    bind(&conn, "Docs", None).unwrap();
    exchange_ledger(&conn, vec![]);
    finish_to_live(&conn, node);
    wait_until("live peer", Duration::from_secs(4), || {
        srv.server.connected_peers("s1") >= 1
    });
    conn
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct GrantKey {
    principal: String,
    role: String,
    prefix: String,
}

fn keys_from(grants: impl IntoIterator<Item = bytehive_core::config::GrantDef>) -> Vec<GrantKey> {
    let mut out: Vec<GrantKey> = grants
        .into_iter()
        .map(|g| GrantKey {
            principal: g.principal,
            role: g.role,
            prefix: g.prefix,
        })
        .collect();
    out.sort_by(|a, b| {
        a.principal
            .cmp(&b.principal)
            .then(a.prefix.cmp(&b.prefix))
            .then(a.role.cmp(&b.role))
    });
    out
}

fn memory_grants(srv: &GrantServer, share_id: &str) -> Vec<GrantKey> {
    keys_from(srv.shares.grants_for_share(share_id))
}

fn persisted_grants(cfg_path: &Path, share_id: &str) -> Vec<GrantKey> {
    let cfg = FrameworkConfig::load(cfg_path).unwrap();
    keys_from(cfg.grants.into_iter().filter(|g| g.share_id == share_id))
}

fn has_grant(grants: &[GrantKey], principal: &str, role: &str, prefix: &str) -> bool {
    grants.iter().any(|g| {
        g.principal == principal && g.role == role && g.prefix == prefix
    })
}

fn wait_grants_eq(
    srv: &GrantServer,
    share_id: &str,
    expected: &[(&str, &str, &str)],
) {
    let expected: Vec<GrantKey> = keys_from(expected.iter().map(|(p, r, pref)| {
        bytehive_core::config::GrantDef {
            share_id: share_id.to_string(),
            principal_type: "user".into(),
            principal: (*p).to_string(),
            role: (*r).to_string(),
            prefix: (*pref).to_string(),
        }
    }));
    wait_until("grants updated in memory and config", Duration::from_secs(8), || {
        memory_grants(srv, share_id) == expected
            && persisted_grants(&srv.cfg_path, share_id) == expected
    });
}

fn wait_event_matching(
    rx: &BusReceiver,
    topic: &str,
    timeout: Duration,
    mut pred: impl FnMut(&BusMessage) -> bool,
) -> Arc<BusMessage> {
    let deadline = Instant::now() + timeout;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        assert!(!left.is_zero(), "timed out waiting for bus topic {topic}");
        match rx.recv_timeout(left.min(Duration::from_millis(100))) {
            Ok(m) if m.topic == topic && pred(&m) => return m,
            Ok(_) => continue,
            Err(crossbeam_channel::RecvTimeoutError::Timeout) => continue,
            Err(crossbeam_channel::RecvTimeoutError::Disconnected) => {
                panic!("bus disconnected waiting for {topic}")
            }
        }
    }
}

#[test]
fn client_rename_moves_grants_and_publishes_share_id() {
    let dir = tmp_dir("cross_rename");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    std::fs::create_dir_all(root.join("docs/sub")).unwrap();
    std::fs::write(root.join("docs/sub/f.txt"), b"x").unwrap();
    std::fs::write(root.join("docs/top.txt"), b"y").unwrap();
    let (id_dir, fp) = make_identity(&dir, "client");
    let grants = [
        ("alice", "editor", ""),
        ("bob", "viewer", "docs"),
        ("bob", "viewer", "docs/sub"),
        ("carol", "viewer", "docs2"),
        ("dave", "viewer", "unrelated"),
    ];
    let srv = start_grant_server(
        &dir,
        &root,
        "s1",
        &grants,
        &[(&fp, Some("alice"))],
    );
    let rx = srv.bus.subscribe("filesync.*", 64);
    let conn = live_conn(&srv, &id_dir, "alice-node");
    conn.send(&Message::Rename {
        from: PathBuf::from("docs"),
        to: PathBuf::from("moved"),
        action_ms: now_ms(),
    })
    .unwrap();
    wait_until("rename applied on disk", Duration::from_secs(5), || {
        root.join("moved/sub/f.txt").exists() && !root.join("docs").exists()
    });
    let expected = [
        ("alice", "editor", ""),
        ("bob", "viewer", "moved"),
        ("bob", "viewer", "moved/sub"),
        ("carol", "viewer", "docs2"),
        ("dave", "viewer", "unrelated"),
    ];
    wait_grants_eq(&srv, "s1", &expected);
    let ev = wait_event_matching(
        &rx,
        "filesync.file_renamed",
        Duration::from_secs(4),
        |m| {
            m.payload["share_id"] == "s1"
                && m.payload["from"] == "docs"
                && m.payload["to"] == "moved"
        },
    );
    assert_eq!(ev.payload["share_id"], "s1");
    assert_eq!(ev.payload["from"], "docs");
    assert_eq!(ev.payload["to"], "moved");
    conn.shutdown();
}

#[test]
fn client_delete_revokes_grants_and_publishes_share_id() {
    let dir = tmp_dir("cross_delete");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    std::fs::create_dir_all(root.join("docs/sub/deep")).unwrap();
    std::fs::create_dir_all(root.join("docs/sub2")).unwrap();
    std::fs::write(root.join("docs/sub/deep/a.txt"), b"a").unwrap();
    std::fs::write(root.join("docs/file.txt"), b"f").unwrap();
    std::fs::write(root.join("docs/sub2/keep.txt"), b"k").unwrap();
    std::fs::write(root.join("other.txt"), b"o").unwrap();
    std::fs::write(root.join("top.txt"), b"t").unwrap();
    let (id_dir, fp) = make_identity(&dir, "client");
    let grants = [
        ("alice", "editor", ""),
        ("bob", "viewer", "docs/sub"),
        ("bob", "viewer", "docs/sub/deep"),
        ("bob", "viewer", "docs"),
        ("bob", "viewer", "docs/sub2"),
        ("bob", "viewer", "docs/file.txt"),
        ("bob", "viewer", "other"),
        ("bob", "viewer", "top.txt"),
    ];
    let srv = start_grant_server(&dir, &root, "s1", &grants, &[(&fp, Some("alice"))]);
    let rx = srv.bus.subscribe("filesync.*", 64);
    let conn = live_conn(&srv, &id_dir, "alice-node");
    let deleted = vec![
        PathBuf::from("docs/sub"),
        PathBuf::from("docs/file.txt"),
        PathBuf::from("top.txt"),
    ];
    conn.send(&Message::Delete {
        paths: deleted.clone(),
        deleted_at_ms: now_ms(),
        deleter: "alice-node".into(),
    })
    .unwrap();
    wait_until("delete applied on disk", Duration::from_secs(5), || {
        !root.join("docs/sub").exists()
            && !root.join("docs/file.txt").exists()
            && !root.join("top.txt").exists()
    });
    let expected = [
        ("alice", "editor", ""),
        ("bob", "viewer", "docs"),
        ("bob", "viewer", "docs/sub2"),
        ("bob", "viewer", "other"),
    ];
    wait_grants_eq(&srv, "s1", &expected);
    let ev = wait_event_matching(
        &rx,
        "filesync.file_deleted",
        Duration::from_secs(4),
        |m| {
            m.payload["share_id"] == "s1"
                && m.payload["paths"]
                    .as_array()
                    .map(|arr| arr.iter().any(|p| p == "docs/sub"))
                    .unwrap_or(false)
        },
    );
    assert_eq!(ev.payload["share_id"], "s1");
    let paths: Vec<String> = ev.payload["paths"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert!(paths.contains(&"docs/sub".to_string()), "{paths:?}");
    assert!(paths.contains(&"docs/file.txt".to_string()), "{paths:?}");
    assert!(paths.contains(&"top.txt".to_string()), "{paths:?}");
    // Normal client Delete already emits via common::handle_recv_delete_with_meta;
    // the server must not publish a duplicate event for the same commit.
    std::thread::sleep(Duration::from_millis(200));
    let mut extra_deleted_events = 0usize;
    while let Ok(m) = rx.try_recv() {
        if m.topic == "filesync.file_deleted" {
            extra_deleted_events += 1;
        }
    }
    assert_eq!(
        extra_deleted_events, 0,
        "normal client delete must emit exactly one filesync.file_deleted event"
    );
    conn.shutdown();
}

#[test]
fn server_rescan_hold_confirm_revokes_grants_and_discard_preserves() {
    // Confirm fixture.
    let dir = tmp_dir("cross_rescan_confirm");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    let grants = [
        ("alice", "editor", ""),
        ("bob", "viewer", "f0000.txt"),
        ("bob", "viewer", "f0005.txt"),
        ("bob", "viewer", "unrelated"),
    ];
    let srv = start_grant_server(&dir, &root, "s1", &grants, &[]);
    let rx = srv.bus.subscribe("filesync.*", 64);
    let report = ScanTripwireReport {
        pre_manifest_entries: 100,
        deleted_paths: (0..20)
            .map(|i| PathBuf::from(format!("f{i:04}.txt")))
            .collect(),
        removed_entries: Vec::new(),
    };
    let rec = srv.server.check_scan_report("s1", &report).unwrap();
    // Held: grants untouched until admin confirms.
    assert!(has_grant(&memory_grants(&srv, "s1"), "bob", "viewer", "f0000.txt"));
    srv.server
        .resolve_hold("s1", &rec.hold_id, HoldDecision::Confirm)
        .unwrap();
    let expected = [
        ("alice", "editor", ""),
        ("bob", "viewer", "unrelated"),
    ];
    wait_grants_eq(&srv, "s1", &expected);
    let ev = wait_event_matching(
        &rx,
        "filesync.file_deleted",
        Duration::from_secs(4),
        |m| m.payload["share_id"] == "s1",
    );
    assert_eq!(ev.payload["share_id"], "s1");
    let paths: Vec<String> = ev.payload["paths"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert!(paths.contains(&"f0000.txt".to_string()), "paths={paths:?}");
    assert!(paths.contains(&"f0019.txt".to_string()), "paths={paths:?}");
    assert_eq!(paths.len(), 20, "paths={paths:?}");

    // Discard fixture: grants untouched.
    let dir2 = tmp_dir("cross_rescan_discard");
    let root2 = make_share_root(&dir2, "root", "s1", MarkerState::Bound);
    let srv2 = start_grant_server(&dir2, &root2, "s1", &grants, &[]);
    let rec2 = srv2.server.check_scan_report("s1", &report).unwrap();
    srv2.server
        .resolve_hold("s1", &rec2.hold_id, HoldDecision::Discard)
        .unwrap();
    let unchanged = [
        ("alice", "editor", ""),
        ("bob", "viewer", "f0000.txt"),
        ("bob", "viewer", "f0005.txt"),
        ("bob", "viewer", "unrelated"),
    ];
    wait_grants_eq(&srv2, "s1", &unchanged);
}

#[test]
fn live_delete_hold_confirm_revokes_grants() {
    let dir = tmp_dir("cross_live_delete");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    for i in 0..30 {
        std::fs::write(root.join(format!("f{i:04}.txt")), b"x").unwrap();
    }
    let (id_dir, fp) = make_identity(&dir, "client");
    let grants = [
        ("alice", "editor", ""),
        ("bob", "viewer", "f0000.txt"),
        ("bob", "viewer", "f0010.txt"),
        ("bob", "viewer", "keep.txt"),
    ];
    let srv = start_grant_server(&dir, &root, "s1", &grants, &[(&fp, Some("alice"))]);
    let rx = srv.bus.subscribe("filesync.*", 64);
    let conn = live_conn(&srv, &id_dir, "alice-node");
    let burst: Vec<PathBuf> = (0..20)
        .map(|i| PathBuf::from(format!("f{i:04}.txt")))
        .collect();
    conn.send(&Message::Delete {
        paths: burst.clone(),
        deleted_at_ms: now_ms(),
        deleter: "alice-node".into(),
    })
    .unwrap();
    wait_until("live delete hold", Duration::from_secs(4), || {
        srv.server
            .list_holds("s1")
            .iter()
            .any(|h| h.origin == bytehive_filesync::tripwire::HoldOrigin::LiveDelete)
    });
    let hold_id = srv.server.list_holds("s1")[0].hold_id.clone();
    // Held: files and grants remain.
    assert!(root.join("f0000.txt").exists());
    assert!(has_grant(&memory_grants(&srv, "s1"), "bob", "viewer", "f0000.txt"));
    srv.server
        .resolve_hold("s1", &hold_id, HoldDecision::Confirm)
        .unwrap();
    for p in &burst {
        assert!(!root.join(p).exists());
    }
    let expected = [
        ("alice", "editor", ""),
        ("bob", "viewer", "keep.txt"),
    ];
    wait_grants_eq(&srv, "s1", &expected);
    let ev = wait_event_matching(
        &rx,
        "filesync.file_deleted",
        Duration::from_secs(4),
        |m| m.payload["share_id"] == "s1",
    );
    let paths: Vec<String> = ev.payload["paths"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(paths.len(), 20, "paths={paths:?}");
    assert!(paths.contains(&"f0000.txt".to_string()), "paths={paths:?}");
    assert!(paths.contains(&"f0019.txt".to_string()), "paths={paths:?}");
    conn.shutdown();
}

#[test]
fn local_watcher_rename_and_delete_maintain_grants_and_share_id_events() {
    let dir = tmp_dir("cross_watcher");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    std::fs::create_dir_all(root.join("watched/sub")).unwrap();
    std::fs::write(root.join("watched/sub/f.txt"), b"x").unwrap();
    let grants = [
        ("alice", "editor", ""),
        ("bob", "viewer", "watched"),
        ("bob", "viewer", "watched/sub"),
        ("bob", "viewer", "watched/sub/f.txt"),
    ];
    let srv = start_grant_server(&dir, &root, "s1", &grants, &[]);
    // Give the watcher thread time to install its inotify watches.
    std::thread::sleep(Duration::from_millis(400));
    let rx = srv.bus.subscribe("filesync.*", 64);

    std::fs::rename(root.join("watched"), root.join("moved")).unwrap();
    wait_until("watcher rename applied", Duration::from_secs(8), || {
        memory_grants(&srv, "s1").iter().any(|g| g.prefix == "moved")
    });
    let expected_after_rename = [
        ("alice", "editor", ""),
        ("bob", "viewer", "moved"),
        ("bob", "viewer", "moved/sub"),
        ("bob", "viewer", "moved/sub/f.txt"),
    ];
    wait_grants_eq(&srv, "s1", &expected_after_rename);
    let ev = wait_event_matching(
        &rx,
        "filesync.file_renamed",
        Duration::from_secs(4),
        |m| {
            m.payload["share_id"] == "s1"
                && m.payload["from"] == "watched"
                && m.payload["to"] == "moved"
        },
    );
    assert_eq!(ev.payload["share_id"], "s1");
    assert_eq!(ev.payload["from"], "watched");
    assert_eq!(ev.payload["to"], "moved");

    std::fs::remove_file(root.join("moved/sub/f.txt")).unwrap();
    wait_until("watcher delete applied", Duration::from_secs(8), || {
        !has_grant(&memory_grants(&srv, "s1"), "bob", "viewer", "moved/sub/f.txt")
    });
    let expected_after_delete = [
        ("alice", "editor", ""),
        ("bob", "viewer", "moved"),
        ("bob", "viewer", "moved/sub"),
    ];
    wait_grants_eq(&srv, "s1", &expected_after_delete);
    let ev2 = wait_event_matching(
        &rx,
        "filesync.file_deleted",
        Duration::from_secs(4),
        |m| {
            m.payload["share_id"] == "s1"
                && m.payload["paths"]
                    .as_array()
                    .map(|arr| arr.iter().any(|p| p == "moved/sub/f.txt"))
                    .unwrap_or(false)
        },
    );
    assert_eq!(ev2.payload["share_id"], "s1");
    let paths: Vec<String> = ev2.payload["paths"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert!(
        paths.contains(&"moved/sub/f.txt".to_string()),
        "delete event paths={paths:?}"
    );
}

#[test]
fn inbound_hold_confirm_publishes_file_deleted_event() {
    let dir = tmp_dir("cross_inbound_confirm");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    std::fs::write(root.join("f0000.txt"), b"a").unwrap();
    std::fs::write(root.join("f0001.txt"), b"b").unwrap();
    let grants = [
        ("alice", "editor", ""),
        ("bob", "viewer", "f0000.txt"),
    ];
    let srv = start_grant_server(&dir, &root, "s1", &grants, &[]);
    let rx = srv.bus.subscribe("filesync.*", 64);
    let paths = vec![PathBuf::from("f0000.txt"), PathBuf::from("f0001.txt")];
    let hold_id = {
        let reg = srv.server.holds_handle();
        let mut reg = reg.lock();
        reg.register_inbound_hold(
            "s1",
            "holder-fp",
            Some("holder-node".into()),
            Some("alice".into()),
            paths.clone(),
            paths.len() as u64,
            paths.clone(),
            now_ms(),
        )
        .hold_id
    };
    srv.server
        .resolve_hold("s1", &hold_id, HoldDecision::Confirm)
        .unwrap();
    assert!(!root.join("f0000.txt").exists());
    assert!(!root.join("f0001.txt").exists());
    let ev = wait_event_matching(
        &rx,
        "filesync.file_deleted",
        Duration::from_secs(4),
        |m| m.payload["share_id"] == "s1",
    );
    let got: Vec<String> = ev.payload["paths"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert_eq!(got, vec!["f0000.txt".to_string(), "f0001.txt".to_string()]);
    assert_eq!(ev.payload["node"], "test-srv");
}

#[test]
fn converged_stale_copy_delete_publishes_file_deleted_event() {
    let dir = tmp_dir("cross_converged_delete");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    std::fs::write(root.join("stale.txt"), b"stale local copy").unwrap();
    let (id_dir, fp) = make_identity(&dir, "client");
    let grants = [
        ("alice", "editor", ""),
        ("bob", "viewer", "stale.txt"),
    ];
    let srv = start_grant_server(&dir, &root, "s1", &grants, &[(&fp, Some("alice"))]);
    // A tombstone newer than the server's stale copy makes initial sync
    // converge by deleting the local file.
    srv.engine.record_delete(
        PathBuf::from("stale.txt"),
        now_ms() + 5_000,
        "peer-node",
        None,
        None,
    );
    let rx = srv.bus.subscribe("filesync.*", 64);
    let conn = connect(&srv.addr, &id_dir);
    hello_ok(&conn, "alice-node");
    bind(&conn, "Docs", None).unwrap();
    exchange_ledger(&conn, vec![]);
    finish_to_live(&conn, "alice-node");
    wait_until("stale server copy converged away", Duration::from_secs(5), || {
        !root.join("stale.txt").exists()
    });
    let ev = wait_event_matching(
        &rx,
        "filesync.file_deleted",
        Duration::from_secs(4),
        |m| {
            m.payload["share_id"] == "s1"
                && m.payload["paths"]
                    .as_array()
                    .map(|arr| arr.iter().any(|p| p == "stale.txt"))
                    .unwrap_or(false)
        },
    );
    assert_eq!(ev.payload["share_id"], "s1");
    assert_eq!(ev.payload["node"], "test-srv");
    let expected = [("alice", "editor", "")];
    wait_grants_eq(&srv, "s1", &expected);
    conn.shutdown();
}
