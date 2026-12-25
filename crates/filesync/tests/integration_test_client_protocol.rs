#![cfg(target_os = "linux")]

//! Coverage for client session/run-loop protocol handling and public client
//! surface not exercised by the existing end-to-end harnesses.
//!
//! All tests use local TCP + TLS (temp dirs only) with a small scripted mock
//! server built on `Connection::new_server`, so failure branches in the
//! handshake/live loops are deterministic and fast.

use std::collections::HashMap;
use std::io;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use bytehive_core::safefs::{read_marker, write_marker, MarkerState, ShareMarker};
use bytehive_core::shares::Role;
use bytehive_core::MessageBus;
use bytehive_filesync::app::build_server_tls_config;
use bytehive_filesync::client::{Client, ClientShareStatus, RunTiming};
use bytehive_filesync::exclusions::{ExclusionConfig, Exclusions};
use bytehive_filesync::gui::state::{new_shared_state, ConnectionStatus};
use bytehive_filesync::protocol::{
    FileBundle, FileData, FileMetadata, Manifest, Message, RejectCode, ShareListItem,
    FILE_CHUNK_SIZE, PROTOCOL_VERSION,
};
use bytehive_filesync::sync_engine::SyncEngine;
use bytehive_filesync::transport::Connection;

fn no_exclusions() -> Arc<Exclusions> {
    Arc::new(Exclusions::compile(&ExclusionConfig::default()))
}

fn make_engine(root: &Path) -> Arc<SyncEngine> {
    std::fs::create_dir_all(root).unwrap();
    Arc::new(SyncEngine::new(
        root.to_path_buf(),
        format!("cli-{:x}", bytehive_filesync::timestamp_id()),
        no_exclusions(),
    ))
}

fn marker(root: &Path, share_id: &str, state: MarkerState) {
    std::fs::create_dir_all(root).unwrap();
    write_marker(
        root,
        &ShareMarker {
            share_id: share_id.to_string(),
            state,
        },
    )
    .unwrap();
}

struct MockServer {
    addr: String,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
    _dir: tempfile::TempDir,
}

impl MockServer {
    fn start<F>(handler: F) -> Self
    where
        F: Fn(usize, &Connection) + Send + Sync + 'static,
    {
        let dir = tempfile::tempdir().unwrap();
        let tls = build_server_tls_config(dir.path()).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = stop.clone();
        let join = thread::Builder::new()
            .name("mock-server".into())
            .spawn(move || {
                let mut n = 0usize;
                loop {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            if stop_thread.load(Ordering::SeqCst) {
                                break;
                            }
                            let _ = stream.set_nodelay(true);
                            if let Ok(conn) = Connection::new_server(stream, tls.clone()) {
                                handler(n, &conn);
                                n += 1;
                            }
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
            })
            .unwrap();
        MockServer {
            addr,
            stop,
            join: Some(join),
            _dir: dir,
        }
    }
}

impl Drop for MockServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wake the blocking accept loop with a dummy connection so the join
        // below completes promptly.
        let _ = TcpStream::connect(&self.addr);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

fn recv_msg(conn: &Connection) -> Message {
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        match conn.recv_timeout(Duration::from_millis(50)) {
            Ok(m) => return m,
            Err(e)
                if e.kind() == io::ErrorKind::TimedOut
                    || e.kind() == io::ErrorKind::WouldBlock =>
            {
                assert!(Instant::now() < deadline, "mock timed out waiting for message");
            }
            Err(e) => panic!("mock recv failed: {e}"),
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
        match conn.recv_timeout(left.min(Duration::from_millis(50))) {
            Ok(m) => return Some(m),
            Err(e)
                if e.kind() == io::ErrorKind::TimedOut
                    || e.kind() == io::ErrorKind::WouldBlock => {}
            Err(_) => return None,
        }
    }
}

fn expect_hello(conn: &Connection) {
    match recv_msg(conn) {
        Message::Hello { .. } => {}
        other => panic!("expected Hello, got {other:?}"),
    }
}

fn send_hello(conn: &Connection, version: u32) {
    conn.send(&Message::Hello {
        node_id: "srv".into(),
        protocol_version: version,
        credential: None,
    })
    .unwrap();
}

fn hello_ok(conn: &Connection) {
    expect_hello(conn);
    send_hello(conn, PROTOCOL_VERSION);
}

fn read_bind(conn: &Connection) -> (String, Option<String>) {
    match recv_msg(conn) {
        Message::ShareBind {
            share_name,
            share_id,
        } => (share_name, share_id),
        other => panic!("expected ShareBind, got {other:?}"),
    }
}

/// Assert the next client frame is the expected `ShareBind` request.
fn expect_share_bind(conn: &Connection, expected_name: &str, expected_id: Option<&str>) {
    let (share_name, share_id) = read_bind(conn);
    assert_eq!(share_name, expected_name, "ShareBind share_name");
    assert_eq!(
        share_id.as_deref(),
        expected_id,
        "ShareBind share_id for {expected_name:?}"
    );
}

fn expect_share_list_request(conn: &Connection) {
    match recv_msg(conn) {
        Message::ShareListRequest => {}
        other => panic!("expected ShareListRequest, got {other:?}"),
    }
}

fn send_bound(conn: &Connection, share_id: &str, regions: Vec<(String, Role)>) {
    conn.send(&Message::ShareBound {
        share_id: share_id.to_string(),
        regions,
    })
    .unwrap();
}

fn full_editor() -> Vec<(String, Role)> {
    vec![(String::new(), Role::Editor)]
}

/// Drive the standard handshake + initial sync through the server ManifestExchange.
/// Returns once the client has sent its ManifestExchange (client is waiting for
/// initial-sync messages / SyncComplete).
fn handshake_to_client_manifest(
    conn: &Connection,
    share_id: &str,
    regions: Vec<(String, Role)>,
) -> String {
    hello_ok(conn);
    expect_share_bind(conn, "Docs", None);
    send_bound(conn, share_id, regions);
    conn.send(&Message::LedgerExchange { entries: vec![] }).unwrap();
    loop {
        match recv_msg(conn) {
            Message::LedgerExchange { .. } => break,
            Message::TripwireReport { .. } => continue,
            other => panic!("expected client LedgerExchange, got {other:?}"),
        }
    }
    conn.send(&Message::ManifestExchange(Manifest {
        files: HashMap::new(),
        node_id: "srv".into(),
    }))
    .unwrap();
    loop {
        match recv_msg(conn) {
            Message::ManifestExchange(_) => break,
            Message::ActionBatchEnd { .. } => continue,
            other => panic!("expected client ManifestExchange, got {other:?}"),
        }
    }
    share_id.to_string()
}

/// Wait until the client sends its ManifestExchange for the initial sync so a
/// mock server does not close the connection while the client is still sending.
fn wait_for_client_manifest(conn: &Connection) {
    loop {
        match recv_msg(conn) {
            Message::ManifestExchange(_) => break,
            Message::LedgerExchange { .. }
            | Message::TripwireReport { .. }
            | Message::ActionBatchEnd { .. } => continue,
            other => panic!("expected client ManifestExchange, got {other:?}"),
        }
    }
}

/// Send SyncComplete for initial sync, then read until the client's own
/// SyncComplete so the client has entered the live phase.
fn finish_initial_sync(conn: &Connection) {
    conn.send(&Message::SyncComplete).unwrap();
    loop {
        match recv_msg(conn) {
            Message::SyncComplete => break,
            _ => {}
        }
    }
}

/// Drive the standard handshake and finish initial sync so the client is live.
fn enter_live_phase(conn: &Connection) {
    handshake_to_client_manifest(conn, "s1", full_editor());
    finish_initial_sync(conn);
}

fn fetch_share_list_error(
    handler: impl Fn(usize, &Connection) + Send + Sync + 'static,
) -> io::Error {
    let srv = MockServer::start(handler);
    let id_dir = tempfile::tempdir().unwrap();
    let tls = bytehive_filesync::app::build_client_tls_config(id_dir.path()).unwrap();
    bytehive_filesync::client::fetch_share_list(&srv.addr, id_dir.path(), tls, "n").unwrap_err()
}

/// Start a mock server that completes Hello and then rejects ShareBind with
/// `code`, asserting the client requested the expected binding.
fn bind_reject_server(
    expected_id: Option<&'static str>,
    code: RejectCode,
    reason: &'static str,
) -> MockServer {
    MockServer::start(move |_n, conn| {
        hello_ok(conn);
        expect_share_bind(conn, "Docs", expected_id);
        conn.send(&Message::Rejected {
            code,
            reason: reason.into(),
        })
        .unwrap();
    })
}

fn make_client(
    dir: &Path,
    addr: &str,
    bind: Option<(&str, Option<&str>)>,
    gui: Option<bytehive_filesync::gui::state::SharedState>,
) -> (Arc<Client>, Arc<SyncEngine>, PathBuf) {
    let root = dir.join("local");
    std::fs::create_dir_all(&root).unwrap();
    let engine = make_engine(&root);
    let client = Arc::new(Client::new_standalone(
        engine.clone(),
        addr.to_string(),
        dir.join("identity"),
        gui,
    ));
    if let Some((name, id)) = bind {
        client.set_share_binding(name, id.map(|s| s.to_string()));
    }
    (client, engine, root)
}

fn make_marked_client(
    dir: &Path,
    addr: &str,
    bind: Option<(&str, Option<&str>)>,
) -> (Arc<Client>, Arc<SyncEngine>, PathBuf) {
    let (client, engine, root) = make_client(dir, addr, bind, None);
    marker(&root, "s1", MarkerState::Bound);
    (client, engine, root)
}

fn wait_until(label: &str, timeout: Duration, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if cond() {
            return;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(cond(), "timed out waiting for {label}");
}

// ---------------------------------------------------------------------------
// Public surface / accessors
// ---------------------------------------------------------------------------

#[test]
fn public_client_accessors_constructors_and_status_handles() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root_cli");
    std::fs::create_dir_all(&root).unwrap();

    // Client::new_in with an explicit identity dir (hermetic).
    let c_new = Client::new_in(
        root.clone(),
        "127.0.0.1:1".into(),
        dir.path().join("identity_new"),
    );
    assert_eq!(c_new.engine().root(), root.as_path());
    assert!(c_new.engine().node_id().starts_with("cli-"));
    assert_eq!(c_new.share_binding(), None);
    assert!(!c_new.adopt_requested());
    assert!(!c_new.is_awaiting_approval());
    assert_eq!(c_new.timing().offline_backoff, Duration::from_secs(30));
    assert_eq!(c_new.status().status, ClientShareStatus::Connecting);

    // Binding / adopt / timing / status handles.
    c_new.set_share_binding("Docs", Some("s1".into()));
    assert_eq!(
        c_new.share_binding(),
        Some(("Docs".to_string(), Some("s1".to_string())))
    );
    c_new.set_adopt_requested(true);
    assert!(c_new.adopt_requested());
    c_new.set_adopt_requested(false);
    c_new.request_adopt();
    assert!(c_new.adopt_requested());
    c_new.set_timing(RunTiming {
        offline_backoff: Duration::from_millis(10),
        revoked_poll: Duration::from_millis(20),
        hold_backoff: Duration::from_millis(30),
        adopt_poll: Duration::from_millis(40),
    });
    assert_eq!(c_new.timing().offline_backoff, Duration::from_millis(10));
    c_new.set_status(ClientShareStatus::ReadOnly);
    assert_eq!(c_new.status().status, ClientShareStatus::ReadOnly);
    assert_eq!(
        c_new.status_handle().read().status,
        ClientShareStatus::ReadOnly
    );
    c_new.signal_retry();
    c_new.retry();
    c_new.force_disconnect();
    c_new.shutdown();

    // Client::new_with_engine.
    let engine = make_engine(&dir.path().join("engine"));
    let bus = MessageBus::new();
    let tls = bytehive_filesync::app::build_ephemeral_client_tls_config();
    let c_with = Client::new_with_engine(
        engine.clone(),
        "127.0.0.1:2".into(),
        bus,
        dir.path().join("id"),
        tls,
    );
    assert!(Arc::ptr_eq(c_with.engine(), &engine));
    assert!(!c_with.is_awaiting_approval());
    c_with.shutdown();

    // new_standalone with None GUI state still works.
    let c_none = Client::new_standalone(
        make_engine(&dir.path().join("engine2")),
        "127.0.0.1:3".into(),
        dir.path().join("id2"),
        None,
    );
    assert_eq!(c_none.status().status, ClientShareStatus::Connecting);
    c_none.shutdown();
}

// ---------------------------------------------------------------------------
// fetch_share_list (free fn + Client method)
// ---------------------------------------------------------------------------

#[test]
fn fetch_share_list_success_for_free_fn_and_client_method() {
    let shares = vec![ShareListItem {
        id: "s1".into(),
        name: "Docs".into(),
        role: Role::Editor,
    }];
    let shares_handler = shares.clone();
    let srv = MockServer::start(move |n, conn| {
        hello_ok(conn);
        expect_share_list_request(conn);
        conn.send(&Message::ShareList {
            shares: shares_handler.clone(),
        })
        .unwrap();
        let _ = n;
    });
    let id_dir = tempfile::tempdir().unwrap();
    let tls = bytehive_filesync::app::build_client_tls_config(id_dir.path()).unwrap();
    let got = bytehive_filesync::client::fetch_share_list(&srv.addr, id_dir.path(), tls, "n1")
        .unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].id, "s1");

    // Client::fetch_share_list reuses the same pinned server cert.
    let root = tempfile::tempdir().unwrap();
    let engine = make_engine(root.path());
    let client = Client::new_standalone(engine, srv.addr.clone(), id_dir.path().to_path_buf(), None);
    let got2 = client.fetch_share_list().unwrap();
    assert_eq!(got2.len(), 1);
    assert_eq!(got2[0].name, "Docs");
    client.shutdown();
}

#[test]
fn fetch_share_list_rejects_protocol_version_mismatch() {
    let err = fetch_share_list_error(|_n, conn| {
        expect_hello(conn);
        send_hello(conn, PROTOCOL_VERSION + 1);
        match try_recv(conn, Duration::from_secs(2)) {
            Some(Message::Rejected {
                code: RejectCode::VersionMismatch,
                ..
            }) => {}
            other => panic!("expected VersionMismatch rejection, got {other:?}"),
        }
    });
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(err.to_string().contains("protocol version mismatch"));
}

#[test]
fn fetch_share_list_reports_awaiting_approval() {
    let err = fetch_share_list_error(|_n, conn| {
        expect_hello(conn);
        conn.send(&Message::ApprovalPending {
            fingerprint: "abcdef".into(),
        })
        .unwrap();
    });
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert!(err.to_string().contains("awaiting_approval"));
}

#[test]
fn fetch_share_list_surfaces_rejected_hello() {
    let err = fetch_share_list_error(|_n, conn| {
        expect_hello(conn);
        conn.send(&Message::Rejected {
            code: RejectCode::Forbidden,
            reason: "banned".into(),
        })
        .unwrap();
    });
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert!(err.to_string().contains("client_rejected"));
    assert!(err.to_string().contains("banned"));
}

#[test]
fn fetch_share_list_surfaces_resync_required() {
    let err = fetch_share_list_error(|_n, conn| {
        expect_hello(conn);
        conn.send(&Message::Rejected {
            code: RejectCode::ResyncRequired,
            reason: "offline longer than the 90-day deletion-ledger retention; admin approval required to resync".into(),
        })
        .unwrap();
    });
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert!(err.to_string().contains("resync_required"), "{err}");
    assert!(err.to_string().contains("Resync requires admin approval"), "{err}");
}

#[test]
fn fetch_share_list_rejects_unexpected_first_message() {
    let err = fetch_share_list_error(|_n, conn| {
        expect_hello(conn);
        conn.send(&Message::SyncComplete).unwrap();
    });
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(err.to_string().contains("expected Hello"));
}

#[test]
fn fetch_share_list_surfaces_rejection_after_share_list_request() {
    let err = fetch_share_list_error(|_n, conn| {
        hello_ok(conn);
        expect_share_list_request(conn);
        conn.send(&Message::Rejected {
            code: RejectCode::Offline,
            reason: "down".into(),
        })
        .unwrap();
    });
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert!(err.to_string().contains("client_rejected (offline)"));
}

#[test]
fn fetch_share_list_surfaces_access_revoked_after_request() {
    let err = fetch_share_list_error(|_n, conn| {
        hello_ok(conn);
        expect_share_list_request(conn);
        conn.send(&Message::AccessRevoked {
            reason: "revoked".into(),
        })
        .unwrap();
    });
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert!(err.to_string().contains("access_revoked"));
}

#[test]
fn fetch_share_list_rejects_unexpected_response_after_request() {
    let err = fetch_share_list_error(|_n, conn| {
        hello_ok(conn);
        expect_share_list_request(conn);
        conn.send(&Message::ManifestExchange(Manifest {
            files: HashMap::new(),
            node_id: "srv".into(),
        }))
        .unwrap();
    });
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(err.to_string().contains("expected ShareList"));
}

// ---------------------------------------------------------------------------
// Session Hello / ShareBind rejection branches
// ---------------------------------------------------------------------------

#[test]
fn session_hello_version_mismatch_is_rejected() {
    // Version mismatch: server expects Rejected VersionMismatch back.
    let srv = MockServer::start(|_n, conn| {
        expect_hello(conn);
        send_hello(conn, PROTOCOL_VERSION + 1);
        match try_recv(conn, Duration::from_secs(2)) {
            Some(Message::Rejected {
                code: RejectCode::VersionMismatch,
                ..
            }) => {}
            other => panic!("expected VersionMismatch, got {other:?}"),
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let (client, _e, _root) = make_client(dir.path(), &srv.addr, None, None);
    let err = client.session().unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(err.to_string().contains("protocol version mismatch"));
}

#[test]
fn session_hello_approval_pending_sets_awaiting_approval() {
    let srv = MockServer::start(|_n, conn| {
        expect_hello(conn);
        conn.send(&Message::ApprovalPending {
            fingerprint: "abcdef0123456789".into(),
        })
        .unwrap();
    });
    let dir = tempfile::tempdir().unwrap();
    let gs = new_shared_state();
    let (client, _e, _root) = make_client(dir.path(), &srv.addr, None, Some(gs.clone()));
    let err = client.session().unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert!(err.to_string().contains("awaiting_approval"));
    assert!(client.is_awaiting_approval());
    assert_eq!(gs.read().status, ConnectionStatus::AwaitingApproval);
}

#[test]
fn session_hello_rejected_sets_error_status() {
    let srv = MockServer::start(|_n, conn| {
        expect_hello(conn);
        conn.send(&Message::Rejected {
            code: RejectCode::Forbidden,
            reason: "nope".into(),
        })
        .unwrap();
    });
    let dir = tempfile::tempdir().unwrap();
    let gs = new_shared_state();
    let (client, _e, _root) = make_client(dir.path(), &srv.addr, None, Some(gs.clone()));
    let err = client.session().unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert!(err.to_string().contains("client_rejected"));
    assert!(!client.is_awaiting_approval());
    match &gs.read().status {
        ConnectionStatus::Error(msg) => {
            assert!(msg.contains("Rejected by server"));
            assert!(msg.contains("nope"));
        }
        other => panic!("expected Error status, got {other:?}"),
    };
}

#[test]
fn session_hello_resync_required_sets_clear_status_and_error() {
    let srv = MockServer::start(|_n, conn| {
        expect_hello(conn);
        conn.send(&Message::Rejected {
            code: RejectCode::ResyncRequired,
            reason: "offline longer than the 90-day deletion-ledger retention; admin approval required to resync".into(),
        })
        .unwrap();
    });
    let dir = tempfile::tempdir().unwrap();
    let gs = new_shared_state();
    let (client, _e, _root) = make_client(dir.path(), &srv.addr, None, Some(gs.clone()));
    let err = client.session().unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert!(err.to_string().contains("resync_required"), "{err}");
    assert!(err.to_string().contains("Resync requires admin approval"), "{err}");
    match &gs.read().status {
        ConnectionStatus::Error(msg) => {
            assert!(msg.contains("Resync requires admin approval"), "{msg}");
        }
        other => panic!("expected Error status, got {other:?}"),
    }
    let st = client.status();
    assert!(
        matches!(&st.status, ClientShareStatus::Offline(msg) if msg.contains("Resync requires admin approval")),
        "status={:?}",
        st.status
    );
    assert!(st
        .last_error
        .as_deref()
        .unwrap_or_default()
        .contains("Resync requires admin approval"));
}

#[test]
fn run_loop_resync_required_backs_off_without_tight_loop() {
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let calls_srv = calls.clone();
    let srv = MockServer::start(move |_n, conn| {
        calls_srv.fetch_add(1, Ordering::SeqCst);
        expect_hello(conn);
        conn.send(&Message::Rejected {
            code: RejectCode::ResyncRequired,
            reason: "stale device".into(),
        })
        .unwrap();
    });
    let dir = tempfile::tempdir().unwrap();
    let (client, _e, _root) = make_client(dir.path(), &srv.addr, Some(("Docs", None)), None);
    let c = client.clone();
    let handle = thread::spawn(move || c.run());
    wait_until("resync rejected once", Duration::from_secs(4), || {
        calls.load(Ordering::SeqCst) == 1
    });
    thread::sleep(Duration::from_millis(250));
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "resync rejection must wait (no tight reconnect loop)"
    );
    client.shutdown();
    handle.join().unwrap();
}

#[test]
fn session_hello_unexpected_first_message_is_invalid_data() {
    let srv = MockServer::start(|_n, conn| {
        expect_hello(conn);
        conn.send(&Message::SyncComplete).unwrap();
    });
    let dir = tempfile::tempdir().unwrap();
    let (client, _e, _root) = make_client(dir.path(), &srv.addr, None, None);
    let err = client.session().unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(err.to_string().contains("expected Hello"));
}

#[test]
fn session_bind_unknown_cached_id_is_hard_error_and_preserves_binding() {
    let srv = bind_reject_server(Some("cached-id"), RejectCode::Unknown, "gone");
    let dir = tempfile::tempdir().unwrap();
    let (client, _e, _r) =
        make_client(dir.path(), &srv.addr, Some(("Docs", Some("cached-id"))), None);
    let err = client.session().unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert!(err.to_string().contains("unknown_cached_id"));
    assert!(matches!(
        client.status().status,
        ClientShareStatus::HardError(_)
    ));
    // Explicit binding is preserved (no auto-rebind).
    assert_eq!(
        client.share_binding(),
        Some(("Docs".to_string(), Some("cached-id".to_string())))
    );
}

#[test]
fn session_bind_offline_maps_to_would_block() {
    let srv = bind_reject_server(None, RejectCode::Offline, "maintenance");
    let dir = tempfile::tempdir().unwrap();
    let (client, _e, _r) = make_client(dir.path(), &srv.addr, Some(("Docs", None)), None);
    let err = client.session().unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
    assert!(err.to_string().contains("share_offline"));
    match &client.status().status {
        ClientShareStatus::Offline(msg) => assert!(msg.contains("maintenance")),
        other => panic!("expected Offline, got {other:?}"),
    }
}

#[test]
fn session_bind_forbidden_marks_share_revoked() {
    let srv = bind_reject_server(None, RejectCode::Forbidden, "revoked");
    let dir = tempfile::tempdir().unwrap();
    let (client, _e, _r) = make_client(dir.path(), &srv.addr, Some(("Docs", None)), None);
    let err = client.session().unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert!(err.to_string().contains("bind_forbidden"));
    assert_eq!(client.status().status, ClientShareStatus::Revoked);
}

#[test]
fn session_bind_other_rejection_surfaces_client_rejected() {
    let srv = bind_reject_server(None, RejectCode::Other, "weird");
    let dir = tempfile::tempdir().unwrap();
    let (client, _e, _r) = make_client(dir.path(), &srv.addr, Some(("Docs", None)), None);
    let err = client.session().unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert!(err.to_string().contains("client_rejected"));
}

#[test]
fn session_bind_unexpected_message_is_invalid_data() {
    let srv = MockServer::start(|_n, conn| {
        hello_ok(conn);
        expect_share_bind(conn, "Docs", None);
        conn.send(&Message::SyncComplete).unwrap();
    });
    let dir = tempfile::tempdir().unwrap();
    let (client, _e, _r) = make_client(dir.path(), &srv.addr, Some(("Docs", None)), None);
    let err = client.session().unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(err.to_string().contains("expected ShareBound"));
}

#[test]
fn session_share_bind_cache_callback_fires_when_id_discovered() {
    let calls = Arc::new(parking_lot::Mutex::new(Vec::<(String, String)>::new()));
    let calls_srv = calls.clone();
    let srv = MockServer::start(move |_n, conn| {
        hello_ok(conn);
        let (name, id) = read_bind(conn);
        calls_srv.lock().push((name, id.unwrap_or_default()));
        send_bound(conn, "s1", full_editor());
    });
    let dir = tempfile::tempdir().unwrap();
    let (client, _e, root) = make_client(dir.path(), &srv.addr, Some(("Docs", None)), None);
    let cb_calls = Arc::new(parking_lot::Mutex::new(Vec::<(String, String)>::new()));
    let cb_calls2 = cb_calls.clone();
    client.set_share_cache_callback(Arc::new(move |name, id| {
        cb_calls2.lock().push((name.to_string(), id.to_string()));
    }));
    let err = client.session().unwrap_err();
    assert!(err.to_string().contains("needs_adopt"), "err: {err}");
    assert_eq!(client.status().status, ClientShareStatus::NeedsAdopt);
    assert_eq!(
        client.share_binding(),
        Some(("Docs".to_string(), Some("s1".to_string())))
    );
    assert_eq!(
        *calls.lock(),
        vec![("Docs".to_string(), String::new())],
        "client must request binding without a cached id"
    );
    assert_eq!(
        *cb_calls.lock(),
        vec![("Docs".to_string(), "s1".to_string())]
    );
    assert!(read_marker(&root).unwrap().is_none());
}

#[test]
fn session_share_bind_cache_callback_skipped_when_id_unchanged() {
    let calls = Arc::new(parking_lot::Mutex::new(Vec::<(String, String)>::new()));
    let calls_srv = calls.clone();
    let srv2 = MockServer::start(move |_n, conn| {
        hello_ok(conn);
        let (name, id) = read_bind(conn);
        calls_srv.lock().push((name, id.unwrap_or_default()));
        send_bound(conn, "s1", full_editor());
    });
    let dir2 = tempfile::tempdir().unwrap();
    let (client2, _e2, _r2) =
        make_client(dir2.path(), &srv2.addr, Some(("Docs", Some("s1"))), None);
    let cb2 = Arc::new(parking_lot::Mutex::new(Vec::<(String, String)>::new()));
    let cb2c = cb2.clone();
    client2.set_share_cache_callback(Arc::new(move |name, id| {
        cb2c.lock().push((name.to_string(), id.to_string()));
    }));
    let err = client2.session().unwrap_err();
    assert!(err.to_string().contains("needs_adopt"));
    assert_eq!(
        *calls.lock(),
        vec![("Docs".to_string(), "s1".to_string())],
        "client must request binding with its cached id"
    );
    assert!(cb2.lock().is_empty(), "unchanged id must not invoke callback");
}

// ---------------------------------------------------------------------------
// Ledger / Manifest / initial-sync message handling
// ---------------------------------------------------------------------------

#[test]
fn session_ledger_and_manifest_loop_handles_events() {
    let srv = MockServer::start(|_n, conn| {
        hello_ok(conn);
        expect_share_bind(conn, "Docs", None);
        send_bound(conn, "s1", full_editor());
        // Ledger phase: PermissionDenied + AccessChanged (viewer) +
        // TripwireReportAck + LedgerExchange.
        conn.send(&Message::PermissionDenied {
            reason: "ledger-deny".into(),
            paths: vec![PathBuf::from("a.txt")],
        })
        .unwrap();
        conn.send(&Message::AccessChanged {
            regions: vec![(String::new(), Role::Viewer)],
        })
        .unwrap();
        conn.send(&Message::TripwireReportAck {
            client_ref: "unknown-ref".into(),
            hold_id: None,
            count: 0,
            reason: Some("rejected".into()),
        })
        .unwrap();
        conn.send(&Message::LedgerExchange { entries: vec![] }).unwrap();
        match recv_msg(conn) {
            Message::LedgerExchange { .. } => {}
            other => panic!("expected client LedgerExchange, got {other:?}"),
        }
        // Manifest phase: PermissionDenied + AccessChanged (editor) +
        // TripwireResolved (unknown, discard=true done=false => continue) +
        // ManifestExchange.
        conn.send(&Message::PermissionDenied {
            reason: "manifest-deny".into(),
            paths: vec![PathBuf::from("b.txt")],
        })
        .unwrap();
        conn.send(&Message::AccessChanged {
            regions: full_editor(),
        })
        .unwrap();
        conn.send(&Message::TripwireResolved {
            hold_id: "unknown-hold".into(),
            discard: true,
            paths: vec![],
            done: false,
        })
        .unwrap();
        conn.send(&Message::TripwireReportAck {
            client_ref: "unknown-ref".into(),
            hold_id: Some("srv-hold".into()),
            count: 1,
            reason: None,
        })
        .unwrap();
        conn.send(&Message::ManifestExchange(Manifest {
            files: HashMap::new(),
            node_id: "srv".into(),
        }))
        .unwrap();
        loop {
            match recv_msg(conn) {
                Message::ManifestExchange(_) => break,
                other => panic!("expected client ManifestExchange, got {other:?}"),
            }
        }
        // Initial-sync loop: PermissionDenied + AccessChanged + unexpected
        // message (warn-continue), then SyncComplete.
        conn.send(&Message::PermissionDenied {
            reason: "init-deny".into(),
            paths: vec![PathBuf::from("b.txt"), PathBuf::from("c.txt")],
        })
        .unwrap();
        conn.send(&Message::AccessChanged {
            regions: vec![(String::new(), Role::Viewer)],
        })
        .unwrap();
        conn.send(&Message::ChangeAcknowledgment {
            bundle_id: 9,
            sequence_numbers: vec![1],
        })
        .unwrap();
        conn.send(&Message::TripwireReportAck {
            client_ref: "unknown-ref".into(),
            hold_id: None,
            count: 0,
            reason: Some("rejected".into()),
        })
        .unwrap();
        finish_initial_sync(conn);
        // Close to end the live session.
        conn.shutdown();
        let _ = try_recv(conn, Duration::from_millis(100));
    });
    let dir = tempfile::tempdir().unwrap();
    let (client, engine, root) = make_client(dir.path(), &srv.addr, Some(("Docs", None)), None);
    marker(&root, "s1", MarkerState::Bound);
    let res = client.session();
    assert!(res.is_ok(), "session should end cleanly: {res:?}");
    let st = client.status();
    assert_eq!(
        st.permission_denied,
        vec![
            PathBuf::from("a.txt"),
            PathBuf::from("b.txt"),
            PathBuf::from("c.txt"),
        ]
    );
    // Last AccessChanged was viewer, so policy is read-only.
    assert!(!engine.policy().is_full());
    assert_eq!(st.status, ClientShareStatus::ReadOnly);
}

#[test]
fn session_ledger_access_revoked_is_revoked_error() {
    let srv = MockServer::start(|_n, conn| {
        hello_ok(conn);
        expect_share_bind(conn, "Docs", None);
        send_bound(conn, "s1", full_editor());
        conn.send(&Message::AccessRevoked {
            reason: "bye".into(),
        })
        .unwrap();
    });
    let dir = tempfile::tempdir().unwrap();
    let (client, _e, _root) = make_marked_client(dir.path(), &srv.addr, Some(("Docs", None)));
    let err = client.session().unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert!(err.to_string().contains("access_revoked"));
    assert_eq!(client.status().status, ClientShareStatus::Revoked);
}

#[test]
fn session_ledger_tripwire_hold_sets_waiting_admin() {
    let srv = MockServer::start(|_n, conn| {
        hello_ok(conn);
        expect_share_bind(conn, "Docs", None);
        send_bound(conn, "s1", full_editor());
        conn.send(&Message::TripwireHold {
            hold_id: "h1".into(),
            count: 7,
        })
        .unwrap();
    });
    let dir = tempfile::tempdir().unwrap();
    let (client, _e, _root) = make_marked_client(dir.path(), &srv.addr, Some(("Docs", None)));
    let err = client.session().unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
    assert!(err.to_string().contains("tripwire_hold"));
    match client.status().status {
        ClientShareStatus::WaitingAdmin { hold_id, count } => {
            assert_eq!(hold_id, "h1");
            assert_eq!(count, 7);
        }
        other => panic!("expected WaitingAdmin, got {other:?}"),
    }
}

#[test]
fn session_ledger_tripwire_resolved_done_requests_resync() {
    let srv = MockServer::start(|_n, conn| {
        hello_ok(conn);
        expect_share_bind(conn, "Docs", None);
        send_bound(conn, "s1", full_editor());
        conn.send(&Message::TripwireResolved {
            hold_id: "unknown".into(),
            discard: false,
            paths: vec![],
            done: true,
        })
        .unwrap();
    });
    let dir = tempfile::tempdir().unwrap();
    let (client, _e, _root) = make_marked_client(dir.path(), &srv.addr, Some(("Docs", None)));
    let err = client.session().unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::Interrupted);
    assert!(err.to_string().contains("tripwire_resync"));
}

#[test]
fn session_ledger_unexpected_message_is_invalid_data() {
    let srv = MockServer::start(|_n, conn| {
        hello_ok(conn);
        expect_share_bind(conn, "Docs", None);
        send_bound(conn, "s1", full_editor());
        conn.send(&Message::SyncComplete).unwrap();
    });
    let dir = tempfile::tempdir().unwrap();
    let (client, _e, _root) = make_marked_client(dir.path(), &srv.addr, Some(("Docs", None)));
    let err = client.session().unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(err.to_string().contains("expected LedgerExchange"));
}

#[test]
fn session_manifest_access_revoked_is_revoked_error() {
    let srv = MockServer::start(|_n, conn| {
        hello_ok(conn);
        expect_share_bind(conn, "Docs", None);
        send_bound(conn, "s1", full_editor());
        conn.send(&Message::LedgerExchange { entries: vec![] }).unwrap();
        wait_for_client_manifest(conn);
        conn.send(&Message::AccessRevoked {
            reason: "manifest-revoked".into(),
        })
        .unwrap();
    });
    let dir = tempfile::tempdir().unwrap();
    let (client, _e, _root) = make_marked_client(dir.path(), &srv.addr, Some(("Docs", None)));
    let err = client.session().unwrap_err();
    assert!(err.to_string().contains("access_revoked"));
    assert_eq!(client.status().status, ClientShareStatus::Revoked);
}

#[test]
fn session_manifest_tripwire_hold_sets_waiting_admin() {
    let srv = MockServer::start(|_n, conn| {
        hello_ok(conn);
        expect_share_bind(conn, "Docs", None);
        send_bound(conn, "s1", full_editor());
        conn.send(&Message::LedgerExchange { entries: vec![] }).unwrap();
        wait_for_client_manifest(conn);
        conn.send(&Message::TripwireHold {
            hold_id: "mh".into(),
            count: 3,
        })
        .unwrap();
    });
    let dir = tempfile::tempdir().unwrap();
    let (client, _e, _root) = make_marked_client(dir.path(), &srv.addr, Some(("Docs", None)));
    let err = client.session().unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
    assert!(err.to_string().contains("tripwire_hold"));
    assert!(matches!(
        client.status().status,
        ClientShareStatus::WaitingAdmin { .. }
    ));
}

#[test]
fn session_manifest_tripwire_resolved_done_requests_resync() {
    let srv = MockServer::start(|_n, conn| {
        hello_ok(conn);
        expect_share_bind(conn, "Docs", None);
        send_bound(conn, "s1", full_editor());
        conn.send(&Message::LedgerExchange { entries: vec![] }).unwrap();
        wait_for_client_manifest(conn);
        conn.send(&Message::TripwireResolved {
            hold_id: "x".into(),
            discard: false,
            paths: vec![],
            done: true,
        })
        .unwrap();
    });
    let dir = tempfile::tempdir().unwrap();
    let (client, _e, _root) = make_marked_client(dir.path(), &srv.addr, Some(("Docs", None)));
    let err = client.session().unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::Interrupted);
    assert!(err.to_string().contains("tripwire_resync"));
}

#[test]
fn session_manifest_unexpected_message_is_invalid_data() {
    let srv = MockServer::start(|_n, conn| {
        hello_ok(conn);
        expect_share_bind(conn, "Docs", None);
        send_bound(conn, "s1", full_editor());
        conn.send(&Message::LedgerExchange { entries: vec![] }).unwrap();
        wait_for_client_manifest(conn);
        conn.send(&Message::SyncComplete).unwrap();
    });
    let dir = tempfile::tempdir().unwrap();
    let (client, _e, _root) = make_marked_client(dir.path(), &srv.addr, Some(("Docs", None)));
    let err = client.session().unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert!(err.to_string().contains("expected ManifestExchange"));
}

#[test]
fn session_initial_sync_insufficient_disk_space_is_storage_full() {
    let srv = MockServer::start(|_n, conn| {
        handshake_to_client_manifest(conn, "s1", full_editor());
        conn.send(&Message::InsufficientDiskSpace {
            available_bytes: 10,
            required_bytes: 99,
        })
        .unwrap();
    });
    let dir = tempfile::tempdir().unwrap();
    let (client, _e, _root) = make_marked_client(dir.path(), &srv.addr, Some(("Docs", None)));
    let err = client.session().unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::StorageFull);
    assert!(err.to_string().contains("server out of disk space"));
}

#[test]
fn session_initial_sync_access_revoked_is_revoked_error() {
    let srv = MockServer::start(|_n, conn| {
        handshake_to_client_manifest(conn, "s1", full_editor());
        conn.send(&Message::AccessRevoked {
            reason: "init-revoked".into(),
        })
        .unwrap();
    });
    let dir = tempfile::tempdir().unwrap();
    let (client, _e, _root) = make_marked_client(dir.path(), &srv.addr, Some(("Docs", None)));
    let err = client.session().unwrap_err();
    assert!(err.to_string().contains("access_revoked"));
    assert_eq!(client.status().status, ClientShareStatus::Revoked);
}

#[test]
fn session_initial_sync_tripwire_hold_sets_waiting_admin() {
    let srv = MockServer::start(|_n, conn| {
        handshake_to_client_manifest(conn, "s1", full_editor());
        conn.send(&Message::TripwireHold {
            hold_id: "ih".into(),
            count: 11,
        })
        .unwrap();
    });
    let dir = tempfile::tempdir().unwrap();
    let (client, _e, _root) = make_marked_client(dir.path(), &srv.addr, Some(("Docs", None)));
    let err = client.session().unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
    assert!(err.to_string().contains("tripwire_hold"));
    assert!(matches!(
        client.status().status,
        ClientShareStatus::WaitingAdmin { .. }
    ));
}

#[test]
fn session_initial_sync_request_chunks_retransmit_does_not_commit_incomplete() {
    let srv = MockServer::start(|_n, conn| {
        handshake_to_client_manifest(conn, "s1", full_editor());
        let mut meta = mk_meta("miss.bin", b"abcd", 1_000);
        meta.size = FILE_CHUNK_SIZE as u64 + 4;
        conn.send(&Message::LargeFileStart {
            metadata: meta,
            total_chunks: 2,
            action_ms: None,
            base_hash: None,
        })
        .unwrap();
        conn.send(&Message::LargeFileChunk {
            path: PathBuf::from("miss.bin"),
            chunk_index: 0,
            data: b"ab".to_vec(),
        })
        .unwrap();
        conn.send(&Message::LargeFileEnd {
            path: PathBuf::from("miss.bin"),
            final_hash: *blake3::hash(b"abcd").as_bytes(),
        })
        .unwrap();
        match recv_msg(conn) {
            Message::RequestChunks {
                path,
                chunk_indices,
            } => {
                assert_eq!(path, PathBuf::from("miss.bin"));
                assert_eq!(chunk_indices, vec![1]);
            }
            other => panic!("expected RequestChunks, got {other:?}"),
        }
        // End the initial sync without delivering the missing chunk.
        finish_initial_sync(conn);
        conn.shutdown();
        let _ = try_recv(conn, Duration::from_millis(100));
    });
    let dir = tempfile::tempdir().unwrap();
    let (client, _e, root) = make_marked_client(dir.path(), &srv.addr, Some(("Docs", None)));
    let res = client.session();
    assert!(res.is_ok(), "retransmit session should finish: {res:?}");
    assert!(!root.join("miss.bin").exists(), "incomplete transfer not committed");
}

#[test]
fn session_initial_sync_applies_bundle_large_file_and_delete() {
    let srv = MockServer::start(|_n, conn| {
        handshake_to_client_manifest(conn, "s1", full_editor());
        conn.send(&Message::Bundle(mk_bundle("init.txt", b"hello", 1_000, 2)))
            .unwrap();
        conn.send(&Message::LargeFileStart {
            metadata: mk_meta("initbig.bin", b"bigdata", 1_000),
            total_chunks: 1,
            action_ms: Some(1_000),

            base_hash: None,
        })
        .unwrap();
        conn.send(&Message::LargeFileChunk {
            path: PathBuf::from("initbig.bin"),
            chunk_index: 0,
            data: b"bigdata".to_vec(),
        })
        .unwrap();
        conn.send(&Message::LargeFileEnd {
            path: PathBuf::from("initbig.bin"),
            final_hash: *blake3::hash(b"bigdata").as_bytes(),
        })
        .unwrap();
        conn.send(&Message::Delete {
            paths: vec![PathBuf::from("gone.txt")],
            deleted_at_ms: 10,
            deleter: "srv".into(),
        })
        .unwrap();
        finish_initial_sync(conn);
        conn.shutdown();
        let _ = try_recv(conn, Duration::from_millis(100));
    });
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("local");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("gone.txt"), b"bye").unwrap();
    let gs = new_shared_state();
    let (client, _e, _root) =
        make_client(dir.path(), &srv.addr, Some(("Docs", None)), Some(gs.clone()));
    marker(&root, "s1", MarkerState::Bound);
    let res = client.session();
    assert!(res.is_ok(), "initial sync should complete: {res:?}");
    assert_eq!(std::fs::read(root.join("init.txt")).unwrap(), b"hello");
    assert_eq!(std::fs::read(root.join("initbig.bin")).unwrap(), b"bigdata");
    assert!(!root.join("gone.txt").exists());
    let snap = gs.read().clone();
    assert!(snap.files_received >= 2);
    assert!(snap.bytes_received >= 12);
}

#[test]
fn open_connection_rejects_pinned_server_fingerprint_mismatch() {
    let srv = MockServer::start(|_n, conn| {
        let _ = try_recv(conn, Duration::from_millis(600));
    });
    let dir = tempfile::tempdir().unwrap();
    let id_dir = dir.path().join("identity");
    std::fs::create_dir_all(&id_dir).unwrap();
    // Pin an unrelated fingerprint for this server address.
    let mut ks = bytehive_filesync::KnownServers::load_or_create(id_dir.join("known_servers.toml"));
    ks.try_pin(&srv.addr, &"ab".repeat(32)).unwrap();
    let root = dir.path().join("local");
    let engine = make_engine(&root);
    let client = Client::new_standalone(engine, srv.addr.clone(), id_dir, None);
    let err = client.fetch_share_list().unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert!(err.to_string().contains("SERVER FINGERPRINT MISMATCH"));
    assert!(err.to_string().contains("abababababababab"));
}

#[test]
fn open_connection_refuses_corrupt_known_servers_instead_of_tofu_pinning() {
    let srv = MockServer::start(|_n, conn| {
        let _ = try_recv(conn, Duration::from_millis(600));
    });
    let dir = tempfile::tempdir().unwrap();
    let id_dir = dir.path().join("identity");
    std::fs::create_dir_all(&id_dir).unwrap();
    let known_servers_path = id_dir.join("known_servers.toml");
    let corrupt = b"[[servers]\nthis is not valid toml";
    std::fs::write(&known_servers_path, corrupt).unwrap();

    let root = dir.path().join("local");
    let engine = make_engine(&root);
    let client = Client::new_standalone(engine, srv.addr.clone(), id_dir, None);
    let err = client.fetch_share_list().unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    let msg = err.to_string();
    assert!(
        msg.contains("known_servers") && msg.contains("refusing"),
        "unexpected error: {msg}"
    );
    // Fail closed: the corrupt file must not be overwritten by a TOFU pin.
    assert_eq!(std::fs::read(&known_servers_path).unwrap(), corrupt);
}

fn mk_meta(rel: &str, content: &[u8], mtime_ms: u64) -> FileMetadata {
    FileMetadata {
        rel_path: PathBuf::from(rel),
        size: content.len() as u64,
        hash: *blake3::hash(content).as_bytes(),
        modified_ms: mtime_ms,
        change_sequence: 0,
        is_dir: false,
    }
}

fn mk_bundle(rel: &str, content: &[u8], mtime_ms: u64, seq: u64) -> FileBundle {
    let mut meta = mk_meta(rel, content, mtime_ms);
    meta.change_sequence = seq;
    FileBundle {
        files: vec![FileData {
            metadata: meta,
            content: content.to_vec(),
            action_ms: None,

            base_hash: None,
        }],
        bundle_id: 7,
    }
}

// ---------------------------------------------------------------------------
// Live phase message handling
// ---------------------------------------------------------------------------

#[test]
fn live_phase_applies_bundle_large_file_rename_and_delete_with_stats() {
    let srv = MockServer::start(|_n, conn| {
        enter_live_phase(conn);
        // Live messages processed by recv_loop before the terminating
        // InsufficientDiskSpace.
        conn.send(&Message::Bundle(mk_bundle("new.txt", b"hi", 1_000, 5)))
            .unwrap();
        conn.send(&Message::LargeFileStart {
            metadata: mk_meta("big.bin", b"largecontent", 1_000),
            total_chunks: 1,
            action_ms: None,

            base_hash: None,
        })
        .unwrap();
        conn.send(&Message::LargeFileChunk {
            path: PathBuf::from("big.bin"),
            chunk_index: 0,
            data: b"largecontent".to_vec(),
        })
        .unwrap();
        conn.send(&Message::LargeFileEnd {
            path: PathBuf::from("big.bin"),
            final_hash: *blake3::hash(b"largecontent").as_bytes(),
        })
        .unwrap();
        conn.send(&Message::Rename {
            from: PathBuf::from("new.txt"),
            to: PathBuf::from("moved.txt"),
            action_ms: 5,
        })
        .unwrap();
        conn.send(&Message::Delete {
            paths: vec![PathBuf::from("old.txt")],
            deleted_at_ms: 5,
            deleter: "srv".into(),
        })
        .unwrap();
        conn.send(&Message::ChangeAcknowledgment {
            bundle_id: 7,
            sequence_numbers: vec![5],
        })
        .unwrap();
        conn.send(&Message::ActionBatchAck { upto_seq: 4 }).unwrap();
        // Terminator: recv_loop logs and returns.
        conn.send(&Message::InsufficientDiskSpace {
            available_bytes: 1,
            required_bytes: 2,
        })
        .unwrap();
        conn.shutdown();
        let _ = try_recv(conn, Duration::from_millis(100));
    });
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("local");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("old.txt"), b"old").unwrap();
    let gs = new_shared_state();
    let (client, engine, _root) =
        make_client(dir.path(), &srv.addr, Some(("Docs", None)), Some(gs.clone()));
    marker(&root, "s1", MarkerState::Bound);
    let res = client.session();
    assert!(res.is_ok(), "live close via InsufficientDiskSpace should end Ok: {res:?}");
    assert_eq!(std::fs::read(root.join("moved.txt")).unwrap(), b"hi");
    assert!(!root.join("old.txt").exists(), "live delete applied");
    assert_eq!(std::fs::read(root.join("big.bin")).unwrap(), b"largecontent");
    assert!(engine.policy().is_full());
    let snap = gs.read().clone();
    assert!(snap.files_received >= 2);
    assert!(snap.bytes_received >= 14);
}

#[test]
fn live_phase_tracks_permission_denied_and_access_policy() {
    let srv = MockServer::start(|_n, conn| {
        enter_live_phase(conn);
        conn.send(&Message::PermissionDenied {
            reason: "live-deny".into(),
            paths: vec![PathBuf::from("denied.txt")],
        })
        .unwrap();
        conn.send(&Message::AccessChanged {
            regions: vec![(String::new(), Role::Viewer)],
        })
        .unwrap();
        conn.send(&Message::AccessChanged {
            regions: full_editor(),
        })
        .unwrap();
        conn.send(&Message::InsufficientDiskSpace {
            available_bytes: 1,
            required_bytes: 2,
        })
        .unwrap();
        conn.shutdown();
        let _ = try_recv(conn, Duration::from_millis(100));
    });
    let dir = tempfile::tempdir().unwrap();
    let (client, engine, _root) =
        make_marked_client(dir.path(), &srv.addr, Some(("Docs", None)));
    let res = client.session();
    assert!(res.is_ok(), "live close via InsufficientDiskSpace should end Ok: {res:?}");
    assert_eq!(
        client.status().permission_denied,
        vec![PathBuf::from("denied.txt")]
    );
    assert!(engine.policy().is_full());
}

#[test]
fn live_phase_ignores_unexpected_hello_and_ends_on_disk_space() {
    let srv = MockServer::start(|_n, conn| {
        enter_live_phase(conn);
        // Unexpected variant in live phase is warned/ignored.
        conn.send(&Message::Hello {
            node_id: "unexpected".into(),
            protocol_version: PROTOCOL_VERSION,
            credential: None,
        })
        .unwrap();
        conn.send(&Message::TripwireReportAck {
            client_ref: "unknown-ref".into(),
            hold_id: None,
            count: 0,
            reason: Some("rejected".into()),
        })
        .unwrap();
        conn.send(&Message::InsufficientDiskSpace {
            available_bytes: 1,
            required_bytes: 2,
        })
        .unwrap();
        conn.shutdown();
        let _ = try_recv(conn, Duration::from_millis(100));
    });
    let dir = tempfile::tempdir().unwrap();
    let (client, _e, root) = make_marked_client(dir.path(), &srv.addr, Some(("Docs", None)));
    let res = client.session();
    assert!(res.is_ok(), "live close via InsufficientDiskSpace should end Ok: {res:?}");
    assert!(
        !root.join("unexpected.txt").exists(),
        "ignored Hello must not create files"
    );
}

#[test]
fn live_access_revoked_ends_session_with_revoked_error() {
    let srv = MockServer::start(|_n, conn| {
        enter_live_phase(conn);
        conn.send(&Message::AccessRevoked {
            reason: "live-revoked".into(),
        })
        .unwrap();
    });
    let dir = tempfile::tempdir().unwrap();
    let (client, _e, _root) =
        make_marked_client(dir.path(), &srv.addr, Some(("Docs", None)));
    let err = client.session().unwrap_err();
    assert!(err.to_string().contains("access_revoked"));
    assert_eq!(client.status().status, ClientShareStatus::Revoked);
}

#[test]
fn live_tripwire_hold_ends_session_with_waiting_admin() {
    let srv = MockServer::start(|_n, conn| {
        enter_live_phase(conn);
        conn.send(&Message::TripwireHold {
            hold_id: "live-hold".into(),
            count: 12,
        })
        .unwrap();
    });
    let dir = tempfile::tempdir().unwrap();
    let (client, _e, _root) =
        make_marked_client(dir.path(), &srv.addr, Some(("Docs", None)));
    let err = client.session().unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
    assert!(err.to_string().contains("tripwire_hold"));
    match client.status().status {
        ClientShareStatus::WaitingAdmin { hold_id, count } => {
            assert_eq!(hold_id, "live-hold");
            assert_eq!(count, 12);
        }
        other => panic!("expected WaitingAdmin, got {other:?}"),
    }
}

#[test]
fn live_tripwire_resolved_confirm_releases_reconstructed_hold() {
    // Seed a client hold from persisted held tombstones; session reconstructs
    // it, sends a TripwireReport, then the mock confirms it during live sync.
    let srv = MockServer::start(|_n, conn| {
        hello_ok(conn);
        expect_share_bind(conn, "Docs", None);
        send_bound(conn, "s1", full_editor());
        // Client sends TripwireReport before its LedgerExchange. The mock
        // assigns a server hold id via TripwireReportAck and later resolves it
        // using that server id (not the client_ref).
        let mut report = None;
        conn.send(&Message::LedgerExchange { entries: vec![] }).unwrap();
        loop {
            match recv_msg(conn) {
                Message::TripwireReport {
                    client_ref,
                    count,
                    sample,
                } => {
                    assert!(report.is_none(), "single hold expected");
                    report = Some((client_ref, count, sample));
                }
                Message::LedgerExchange { .. } => break,
                other => panic!("unexpected during handshake: {other:?}"),
            }
        }
        let (client_ref, count, sample) = report.expect("tripwire report sent");
        assert_eq!(count, 20);
        assert_eq!(sample.len(), 20);
        conn.send(&Message::TripwireReportAck {
            client_ref,
            hold_id: Some("srv-hold-1".into()),
            count,
            reason: None,
        })
        .unwrap();
        conn.send(&Message::ManifestExchange(Manifest {
            files: HashMap::new(),
            node_id: "srv".into(),
        }))
        .unwrap();
        loop {
            match recv_msg(conn) {
                Message::ManifestExchange(_) => break,
                _ => {}
            }
        }
        finish_initial_sync(conn);
        conn.send(&Message::TripwireResolved {
            hold_id: "srv-hold-1".into(),
            discard: false,
            paths: vec![],
            done: true,
        })
        .unwrap();
        let _ = try_recv(conn, Duration::from_millis(300));
    });
    let dir = tempfile::tempdir().unwrap();
    let (client, engine, root) = make_client(dir.path(), &srv.addr, Some(("Docs", None)), None);
    marker(&root, "s1", MarkerState::Bound);
    let entries: Vec<(PathBuf, Option<String>, Option<u64>)> = (0..20)
        .map(|i| {
            (
                PathBuf::from(format!("held{i:02}.txt")),
                Some("0a".repeat(32)),
                Some(10),
            )
        })
        .collect();
    engine.record_deletes_batch(
        &entries,
        bytehive_filesync::ledger::now_ms(),
        "cli",
        bytehive_filesync::ledger::TombstoneOrigin::Held,
    );
    let res = client.session();
    assert!(res.is_ok(), "session after confirm should end Ok: {res:?}");
    assert!(client.status().held_paths.is_empty());
    let st = client.status().status;
    assert!(
        matches!(st, ClientShareStatus::Online),
        "expected Online after confirm, got {st:?}"
    );
    assert!(engine
        .tombstone_paths_with_origin(bytehive_filesync::ledger::TombstoneOrigin::Held)
        .is_empty());
    assert_eq!(
        engine
            .tombstone_paths_with_origin(bytehive_filesync::ledger::TombstoneOrigin::Other)
            .len(),
        20
    );
}

// ---------------------------------------------------------------------------
// Marker / adopt flows (Binding state and explicit adopt)
// ---------------------------------------------------------------------------

#[test]
fn session_binding_marker_resumes_when_id_matches() {
    // Matching binding marker resumes to bound.
    let srv = MockServer::start(|_n, conn| {
        hello_ok(conn);
        expect_share_bind(conn, "Docs", None);
        send_bound(conn, "s1", full_editor());
        // Let the client resume the marker then fail on ledger wait by closing.
        drop(try_recv(conn, Duration::from_millis(150)));
    });
    let dir = tempfile::tempdir().unwrap();
    let (client, _e, root) = make_client(dir.path(), &srv.addr, Some(("Docs", None)), None);
    marker(&root, "s1", MarkerState::Binding);
    let res = client.session();
    assert!(res.is_err(), "server closes before ledger exchange");
    // resume_binding ran: the marker was moved from binding to bound.
    assert!(matches!(
        read_marker(&root),
        Ok(Some(ShareMarker { ref share_id, state: MarkerState::Bound })) if share_id == "s1"
    ));
    assert!(root.join(".bh_filesync/prev-quarantine").is_dir());
}

#[test]
fn session_binding_marker_mismatch_requires_adopt_and_is_untouched() {
    // Mismatched binding marker requires adopt and is left untouched.
    let srv = MockServer::start(|_n, conn| {
        hello_ok(conn);
        expect_share_bind(conn, "Docs", None);
        send_bound(conn, "s1", full_editor());
    });
    let dir = tempfile::tempdir().unwrap();
    let (client, _e, root) = make_client(dir.path(), &srv.addr, Some(("Docs", None)), None);
    marker(&root, "other-share", MarkerState::Binding);
    let err = client.session().unwrap_err();
    assert!(err.to_string().contains("needs_adopt"), "err: {err}");
    assert_eq!(client.status().status, ClientShareStatus::NeedsAdopt);
    assert!(matches!(
        read_marker(&root),
        Ok(Some(ShareMarker { ref share_id, state: MarkerState::Binding })) if share_id == "other-share"
    ));
}

#[test]
fn session_explicit_adopt_quarantines_and_completes_sync() {
    let srv = MockServer::start(|_n, conn| {
        handshake_to_client_manifest(conn, "s1", full_editor());
        finish_initial_sync(conn);
        conn.shutdown();
        let _ = try_recv(conn, Duration::from_millis(100));
    });
    let dir = tempfile::tempdir().unwrap();
    let (client, _e, root) = make_client(dir.path(), &srv.addr, Some(("Docs", None)), None);
    // Pre-existing stale local files/metadata.
    std::fs::create_dir_all(root.join(".bh_filesync/transfers")).unwrap();
    std::fs::write(root.join("oldlocal.txt"), b"mine").unwrap();
    std::fs::write(root.join(".bh_filesync/deletion-ledger.json"), b"stale").unwrap();
    client.set_adopt_requested(true);
    let res = client.session();
    assert!(res.is_ok(), "adopt session should complete: {res:?}");
    assert!(!client.adopt_requested(), "adopt flag cleared after use");
    assert!(matches!(
        read_marker(&root),
        Ok(Some(ShareMarker { ref share_id, state: MarkerState::Bound })) if share_id == "s1"
    ));
    assert!(root.join(".bh_filesync/prev-quarantine/deletion-ledger.json").exists());
    assert!(root.join("oldlocal.txt").exists(), "adopt keeps local files");
}

// ---------------------------------------------------------------------------
// run() loop state/backoff branches
// ---------------------------------------------------------------------------

#[test]
fn run_loop_share_offline_sets_offline_status_and_backs_off() {
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let calls_srv = calls.clone();
    let srv = MockServer::start(move |_n, conn| {
        calls_srv.fetch_add(1, Ordering::SeqCst);
        hello_ok(conn);
        expect_share_bind(conn, "Docs", None);
        conn.send(&Message::Rejected {
            code: RejectCode::Offline,
            reason: "maint".into(),
        })
        .unwrap();
    });
    let dir = tempfile::tempdir().unwrap();
    let (client, _e, _root) = make_marked_client(dir.path(), &srv.addr, Some(("Docs", None)));
    client.set_timing(RunTiming {
        offline_backoff: Duration::from_secs(5),
        ..Default::default()
    });
    let c = client.clone();
    let handle = thread::spawn(move || c.run());
    wait_until("Offline status", Duration::from_secs(4), || {
        matches!(client.status().status, ClientShareStatus::Offline(_))
    });
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "offline backoff must not immediately reconnect"
    );
    client.shutdown();
    handle.join().unwrap();
}

#[test]
fn run_loop_needs_adopt_sets_needs_adopt_status_and_polls() {
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let calls_srv = calls.clone();
    let srv = MockServer::start(move |_n, conn| {
        calls_srv.fetch_add(1, Ordering::SeqCst);
        hello_ok(conn);
        expect_share_bind(conn, "Docs", None);
        send_bound(conn, "s1", full_editor());
    });
    let dir = tempfile::tempdir().unwrap();
    let (client, _e, _root) = make_client(dir.path(), &srv.addr, Some(("Docs", None)), None);
    client.set_timing(RunTiming {
        adopt_poll: Duration::from_secs(5),
        ..Default::default()
    });
    let c = client.clone();
    let handle = thread::spawn(move || c.run());
    wait_until("NeedsAdopt status", Duration::from_secs(4), || {
        client.status().status == ClientShareStatus::NeedsAdopt
    });
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "adopt poll delay must elapse before reconnecting"
    );
    client.shutdown();
    handle.join().unwrap();
}

#[test]
fn run_loop_awaiting_approval_sets_flag_and_waits() {
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let calls_srv = calls.clone();
    let srv = MockServer::start(move |_n, conn| {
        calls_srv.fetch_add(1, Ordering::SeqCst);
        expect_hello(conn);
        conn.send(&Message::ApprovalPending {
            fingerprint: "abcdef".into(),
        })
        .unwrap();
    });
    let dir = tempfile::tempdir().unwrap();
    let (client, _e, _root) = make_client(dir.path(), &srv.addr, Some(("Docs", None)), None);
    let c = client.clone();
    let handle = thread::spawn(move || c.run());
    wait_until("awaiting approval flag", Duration::from_secs(4), || {
        client.is_awaiting_approval()
    });
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "awaiting approval must hold the long poll interval"
    );
    client.shutdown();
    handle.join().unwrap();
}

#[test]
fn run_loop_harderror_wait_forever_retries_on_retry() {
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let calls_srv = calls.clone();
    let srv = MockServer::start(move |n, conn| {
        calls_srv.fetch_add(1, Ordering::SeqCst);
        hello_ok(conn);
        expect_share_bind(conn, "Docs", Some("bad-id"));
        let _ = n;
        conn.send(&Message::Rejected {
            code: RejectCode::Unknown,
            reason: "unknown".into(),
        })
        .unwrap();
    });
    let dir = tempfile::tempdir().unwrap();
    let (client, _e, _root) = make_client(
        dir.path(),
        &srv.addr,
        Some(("Docs", Some("bad-id"))),
        None,
    );
    let c = client.clone();
    let handle = thread::spawn(move || c.run());
    wait_until("HardError status", Duration::from_secs(4), || {
        matches!(client.status().status, ClientShareStatus::HardError(_))
    });
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    // Explicit Retry wakes the wait_forever loop and reconnects.
    client.retry();
    wait_until("second connection after retry", Duration::from_secs(4), || {
        calls.load(Ordering::SeqCst) >= 2
    });
    wait_until("HardError again", Duration::from_secs(4), || {
        matches!(client.status().status, ClientShareStatus::HardError(_))
    });
    client.shutdown();
    handle.join().unwrap();
}

#[test]
fn run_loop_tripwire_hold_sets_waiting_admin_and_backs_off() {
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let calls_srv = calls.clone();
    let srv = MockServer::start(move |_n, conn| {
        calls_srv.fetch_add(1, Ordering::SeqCst);
        hello_ok(conn);
        expect_share_bind(conn, "Docs", None);
        send_bound(conn, "s1", full_editor());
        conn.send(&Message::TripwireHold {
            hold_id: "rh".into(),
            count: 3,
        })
        .unwrap();
    });
    let dir = tempfile::tempdir().unwrap();
    let (client, _e, _root) = make_marked_client(dir.path(), &srv.addr, Some(("Docs", None)));
    client.set_timing(RunTiming {
        hold_backoff: Duration::from_secs(5),
        ..Default::default()
    });
    let c = client.clone();
    let handle = thread::spawn(move || c.run());
    wait_until("WaitingAdmin from run", Duration::from_secs(4), || {
        matches!(client.status().status, ClientShareStatus::WaitingAdmin { .. })
    });
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "hold_backoff must delay reconnecting"
    );
    client.shutdown();
    handle.join().unwrap();
}

#[test]
fn run_loop_client_rejected_waits_and_shutdown_wakes_it() {
    let sent = Arc::new(AtomicBool::new(false));
    let sent_srv = sent.clone();
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let calls_srv = calls.clone();
    let srv = MockServer::start(move |_n, conn| {
        calls_srv.fetch_add(1, Ordering::SeqCst);
        expect_hello(conn);
        conn.send(&Message::Rejected {
            code: RejectCode::Other,
            reason: "nope".into(),
        })
        .unwrap();
        sent_srv.store(true, Ordering::SeqCst);
    });
    let dir = tempfile::tempdir().unwrap();
    let (client, _e, _root) = make_client(dir.path(), &srv.addr, Some(("Docs", None)), None);
    let c = client.clone();
    let handle = thread::spawn(move || c.run());
    wait_until("server sent rejection", Duration::from_secs(4), || {
        sent.load(Ordering::SeqCst)
    });
    client.shutdown();
    handle.join().unwrap();
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "rejected client must not reconnect before its long wait is woken by shutdown"
    );
}

#[test]
fn run_loop_revoked_polls_share_list_and_rearms_when_visible() {
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let calls_srv = calls.clone();
    let rearmed = Arc::new(AtomicBool::new(false));
    let rearmed_srv = rearmed.clone();
    let srv = MockServer::start(move |n, conn| {
        calls_srv.fetch_add(1, Ordering::SeqCst);
        match n {
            0 => {
                hello_ok(conn);
                expect_share_bind(conn, "Docs", None);
                conn.send(&Message::Rejected {
                    code: RejectCode::Forbidden,
                    reason: "revoked".into(),
                })
                .unwrap();
            }
            1 => {
                hello_ok(conn);
                match recv_msg(conn) {
                    Message::ShareListRequest => {}
                    other => panic!("expected ShareListRequest, got {other:?}"),
                }
                conn.send(&Message::ShareList {
                    shares: vec![ShareListItem {
                        id: "s1".into(),
                        name: "Docs".into(),
                        role: Role::Viewer,
                    }],
                })
                .unwrap();
                rearmed_srv.store(true, Ordering::SeqCst);
            }
            _ => {
                hello_ok(conn);
                expect_share_bind(conn, "Docs", None);
                conn.send(&Message::Rejected {
                    code: RejectCode::Forbidden,
                    reason: "still revoked".into(),
                })
                .unwrap();
            }
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let (client, _e, _root) = make_client(dir.path(), &srv.addr, Some(("Docs", None)), None);
    client.set_timing(RunTiming {
        revoked_poll: Duration::from_millis(40),
        ..Default::default()
    });
    let c = client.clone();
    let handle = thread::spawn(move || c.run());
    wait_until("share list rearm", Duration::from_secs(5), || {
        rearmed.load(Ordering::SeqCst)
    });
    wait_until("third connection after rearm", Duration::from_secs(5), || {
        calls.load(Ordering::SeqCst) >= 3
    });
    client.shutdown();
    handle.join().unwrap();
}
