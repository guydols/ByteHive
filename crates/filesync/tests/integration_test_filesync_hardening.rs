#![cfg(target_os = "linux")]

//! Regression tests for filesync audit items 9, 11 and related hardening:
//! reject/delete disconnects active peers, group membership events update or
//! revoke live access without reconnect, pre-approval frame limits vs
//! post-bind large frames, and the per-IP connection cap.

mod test_support;
use test_support::*;

use std::collections::HashMap;
use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytehive_core::app::{App, AppContext};
use bytehive_core::bus::BusMessage;
use bytehive_core::config::{FrameworkConfig, GrantDef};
use bytehive_core::http::HttpRequest;
use bytehive_core::safefs::{write_marker, MarkerState, ShareMarker};
use bytehive_core::shares::{Role, ShareStore};
use bytehive_core::users::{AuthContext, AuthMethod, Group, UserEntry, UserStore, GROUP_ADMIN};
use bytehive_core::MessageBus;
use bytehive_filesync::known_hosts::KnownClients;
use bytehive_filesync::protocol::*;
use bytehive_filesync::server::MAX_CONNECTIONS_PER_IP;
use bytehive_filesync::transport::Connection;
use bytehive_filesync::FileSyncApp;

fn admin_auth() -> Option<AuthContext> {
    Some(AuthContext {
        username: "admin".into(),
        display_name: "admin".into(),
        groups: vec![GROUP_ADMIN.into(), "user".into()],
        method: AuthMethod::Session,
    })
}

fn http_req(method: &str, sub: &str, auth: Option<AuthContext>) -> HttpRequest {
    HttpRequest {
        method: method.into(),
        path: format!("/api/filesync{sub}"),
        query: String::new(),
        headers: HashMap::new(),
        body: Vec::new(),
        auth,
    }
}

fn free_addr() -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().to_string()
}

fn wait_for_addr(addr: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if TcpStream::connect(addr).is_ok() {
            return;
        }
        assert!(Instant::now() < deadline, "server never listened on {addr}");
        std::thread::sleep(Duration::from_millis(25));
    }
}

struct AppFixture {
    _tmp: tempfile::TempDir,
    app: Arc<FileSyncApp>,
    addr: String,
}

impl Drop for AppFixture {
    fn drop(&mut self) {
        self.app.stop();
    }
}

fn start_app_fixture(
    label: &str,
    grants: &[GrantDef],
    user_store: Arc<UserStore>,
    clients: &[(String, Option<String>)],
) -> AppFixture {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let root = dir.join(format!("root-{label}"));
    std::fs::create_dir_all(&root).unwrap();
    write_marker(
        &root,
        &ShareMarker {
            share_id: "s1".into(),
            state: MarkerState::Bound,
        },
    )
    .unwrap();
    let addr = free_addr();
    let cfg_path = dir.join("config.toml");
    let mut grants_toml = String::new();
    for g in grants {
        grants_toml.push_str(&format!(
            "\n[[grants]]\nshare_id = {:?}\nprincipal_type = {:?}\nprincipal = {:?}\nrole = {:?}\nprefix = {:?}\n",
            g.share_id, g.principal_type, g.principal, g.role, g.prefix
        ));
    }
    std::fs::write(
        &cfg_path,
        format!(
            "[framework]\nhttp_addr = \"127.0.0.1:0\"\n\n\
             [apps.filesync]\nmode = \"server\"\nbind_addr = {addr:?}\n\n\
             [[shares]]\nid = \"s1\"\nname = \"Docs\"\npath = {root:?}\nowner = \"admin\"\n{grants_toml}",
            root = root.to_string_lossy(),
        ),
    )
    .unwrap();
    {
        let mut kc = KnownClients::load_from_config(&cfg_path);
        for (fp, user) in clients {
            allow_client(&mut kc, fp, user.as_deref());
        }
    }
    let framework = FrameworkConfig::load(&cfg_path).unwrap();
    let shares = ShareStore::from_config(&framework, Some(cfg_path.clone()));
    let bus = MessageBus::new();
    let (_tx, rx) = crossbeam_channel::unbounded::<()>();
    let ctx = AppContext {
        bus,
        config: framework.app_config("filesync"),
        shutdown: rx,
        auth_service: user_store,
        config_path: cfg_path.clone(),
        shares,
    };
    let app = FileSyncApp::new();
    app.start(ctx).expect("filesync app starts");
    wait_for_addr(&addr);
    AppFixture {
        _tmp: tmp,
        app,
        addr,
    }
}

fn connect_live(addr: &str, id_dir: &Path) -> Connection {
    let conn = connect(addr, id_dir);
    hello_ok(&conn, "node");
    bind(&conn, "Docs", None).expect("bind succeeds");
    exchange_ledger(&conn, Vec::new());
    finish_to_live(&conn, "node");
    // Let the server process our SyncComplete and register the live peer.
    std::thread::sleep(Duration::from_millis(150));
    conn
}

fn expect_revoked_and_closed(conn: &Connection) {
    let deadline = Instant::now() + Duration::from_secs(4);
    let mut saw_revoked = false;
    loop {
        match conn.recv_timeout(Duration::from_millis(100)) {
            Ok(Message::AccessRevoked { .. }) => saw_revoked = true,
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                assert!(Instant::now() < deadline, "connection stayed open after revocation");
            }
            Err(_) => break,
        }
    }
    assert!(saw_revoked, "peer must receive AccessRevoked before disconnect");
}

fn grant(share_id: &str, pt: &str, principal: &str, role: &str, prefix: &str) -> GrantDef {
    GrantDef {
        share_id: share_id.into(),
        principal_type: pt.into(),
        principal: principal.into(),
        role: role.into(),
        prefix: prefix.into(),
    }
}

fn user_entry(name: &str) -> UserEntry {
    UserEntry {
        username: name.into(),
        password_hash: String::new(),
        display_name: name.into(),
        id: String::new(),
    }
}

#[test]
fn reject_and_delete_disconnect_active_peers() {
    let tmp = tempfile::tempdir().unwrap();
    let (id1, fp1) = make_identity(tmp.path(), "c1");
    let (id2, fp2) = make_identity(tmp.path(), "c2");
    let fx = start_app_fixture(
        "reject",
        &[grant("s1", "user", "alice", "editor", "")],
        UserStore::empty(),
        &[
            (fp1.clone(), Some("alice".into())),
            (fp2.clone(), Some("alice".into())),
        ],
    );

    let conn1 = connect_live(&fx.addr, &id1);
    let r = fx
        .app
        .handle_http(&http_req(
            "POST",
            &format!("/known-clients/{fp1}/reject"),
            admin_auth(),
        ))
        .unwrap();
    assert_eq!(r.status, 200);
    expect_revoked_and_closed(&conn1);

    let conn2 = connect_live(&fx.addr, &id2);
    let r = fx
        .app
        .handle_http(&http_req(
            "DELETE",
            &format!("/known-clients/{fp2}"),
            admin_auth(),
        ))
        .unwrap();
    assert_eq!(r.status, 200);
    expect_revoked_and_closed(&conn2);
}

#[test]
fn group_membership_changes_acl_live_and_revokes_on_last_read() {
    let tmp = tempfile::tempdir().unwrap();
    let (id_dir, fp) = make_identity(tmp.path(), "group-client");
    let users = UserStore::new(
        vec![user_entry("alice")],
        vec![
            Group {
                name: "base".into(),
                description: String::new(),
                members: vec!["alice".into()],
            },
            Group {
                name: "extra".into(),
                description: String::new(),
                members: vec!["alice".into()],
            },
        ],
        vec![],
        None,
        String::new(),
    );
    let fx = start_app_fixture(
        "groups",
        &[
            grant("s1", "group", "base", "viewer", ""),
            grant("s1", "group", "extra", "editor", "sub"),
        ],
        Arc::clone(&users),
        &[(fp.clone(), Some("alice".into()))],
    );

    // Subscription manifest advertises the group events.
    let manifest = fx.app.manifest();
    for topic in [
        "core.group.member_added",
        "core.group.member_removed",
        "core.group.deleted",
        "core.group.created",
    ] {
        assert!(
            manifest.subscriptions.contains(&topic),
            "missing subscription {topic}"
        );
    }

    let conn = connect_bind_region_check(&fx.addr, &id_dir);
    let fx_bus_msg = |id: u64, topic: &str, payload| {
        Arc::new(BusMessage {
            id,
            source: "core".into(),
            topic: topic.into(),
            payload,
            timestamp_ms: 0,
        })
    };

    // Remove alice from `extra`: live connection gets AccessChanged (no sub).
    users.remove_member_from_group("extra", "alice").unwrap();
    fx.app.on_message(&fx_bus_msg(
        1,
        "core.group.member_removed",
        serde_json::json!({"group":"extra","username":"alice"}),
    ));
    match recv_message(&conn) {
        Message::AccessChanged { regions } => {
            assert!(regions.contains(&(String::new(), Role::Viewer)));
            assert!(
                !regions.contains(&("sub".to_string(), Role::Editor)),
                "removed group grant must disappear: {regions:?}"
            );
        }
        other => panic!("expected AccessChanged, got {other:?}"),
    }

    // Add alice back to `extra`: same connection receives AccessChanged with sub.
    users.add_member_to_group("extra", "alice").unwrap();
    fx.app.on_message(&fx_bus_msg(
        2,
        "core.group.member_added",
        serde_json::json!({"group":"extra","username":"alice"}),
    ));
    match recv_message(&conn) {
        Message::AccessChanged { regions } => {
            assert!(
                regions.contains(&("sub".to_string(), Role::Editor)),
                "re-granted group membership must restore access: {regions:?}"
            );
        }
        other => panic!("expected AccessChanged, got {other:?}"),
    }

    // Remove the last read grant: connection is revoked and disconnected.
    users.remove_member_from_group("base", "alice").unwrap();
    users.remove_member_from_group("extra", "alice").unwrap();
    fx.app.on_message(&fx_bus_msg(
        3,
        "core.group.member_removed",
        serde_json::json!({"group":"base","username":"alice"}),
    ));
    expect_revoked_and_closed(&conn);
}

fn connect_bind_region_check(addr: &str, id_dir: &Path) -> Connection {
    let conn = connect(addr, id_dir);
    hello_ok(&conn, "node");
    let (_, regions) = bind(&conn, "Docs", None).expect("bind succeeds");
    assert!(regions.contains(&(String::new(), Role::Viewer)));
    assert!(regions.contains(&("sub".to_string(), Role::Editor)));
    exchange_ledger(&conn, Vec::new());
    finish_to_live(&conn, "node");
    // Let the server process our SyncComplete and register the live peer.
    std::thread::sleep(Duration::from_millis(150));
    conn
}

fn recv_message(conn: &Connection) -> Message {
    recv(conn)
}

fn incompressible(len: usize) -> Vec<u8> {
    let mut state: u64 = 0x9E3779B97F4A7C15;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state & 0xFF) as u8
        })
        .collect()
}

fn bundle_with_content(rel: &str, content: Vec<u8>) -> Message {
    let meta = FileMetadata {
        rel_path: PathBuf::from(rel),
        size: content.len() as u64,
        hash: blake3::hash(&content).into(),
        modified_ms: 1_000,
        change_sequence: 0,
        is_dir: false,
    };
    Message::Bundle(FileBundle {
        files: vec![FileData {
            metadata: meta,
            content,
            action_ms: None,
            base_hash: None,
        }],
        bundle_id: 1,
    })
}

#[test]
fn pre_approval_frame_limit_rejects_large_while_post_bind_allows_it() {
    let dir = tmp_dir("frame_limits");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    let (id_dir, fp) = make_identity(&dir, "frame-client");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![grant("s1", "user", "alice", "editor", "")],
        |kc| allow_client(kc, &fp, Some("alice")),
        None,
    );

    let content = incompressible(32 * 1024);
    let msg = bundle_with_content("too-big.bin", content.clone());
    let frame_len = serialise_message(&msg).unwrap().len();
    assert!(
        frame_len > PRE_APPROVAL_MAX_FRAME_BYTES,
        "test frame must exceed the pre-approval limit ({frame_len} B)"
    );

    // Pre-approval oversized frame is rejected and the connection closes.
    let conn = connect(&srv.addr, &id_dir);
    conn.send(&msg).unwrap();
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        match conn.recv_timeout(Duration::from_millis(100)) {
            Ok(_) => {
                assert!(Instant::now() < deadline, "pre-approval connection stayed open");
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                assert!(Instant::now() < deadline, "pre-approval connection stayed open");
            }
            Err(_) => break,
        }
    }

    // Approved + bound connection accepts the same large frame size.
    let live = connect(&srv.addr, &id_dir);
    hello_ok(&live, "alice");
    bind(&live, "Docs", None).unwrap();
    exchange_ledger(&live, Vec::new());
    finish_to_live(&live, "alice");
    live.send(&bundle_with_content("allowed.bin", content.clone())).unwrap();
    wait_until("post-bind large frame written", Duration::from_secs(5), || {
        std::fs::read(root.join("allowed.bin")).is_ok_and(|b| b == content)
    });
}

#[test]
fn per_ip_connection_cap_rejects_excess_raw_connections() {
    let dir = tmp_dir("conn_cap");
    let root = make_share_root(&dir, "root", "s1", MarkerState::Bound);
    let (_id, fp) = make_identity(&dir, "cap-client");
    let srv = start_server(
        &dir,
        vec![share_def("s1", "Docs", &root)],
        vec![],
        |kc| allow_client(kc, &fp, Some("alice")),
        None,
    );
    let mut held = Vec::new();
    for _ in 0..MAX_CONNECTIONS_PER_IP {
        held.push(TcpStream::connect(&srv.addr).unwrap());
    }
    // Give the accept loop time to accept all held connections (handlers
    // block in the TLS handshake on these silent sockets).
    std::thread::sleep(Duration::from_millis(400));
    let mut extra = TcpStream::connect(&srv.addr).unwrap();
    extra
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut buf = [0u8; 1];
    let res = extra.read(&mut buf);
    assert!(
        matches!(res, Ok(0)) || res.is_err(),
        "excess connection must be closed, got {res:?}"
    );
    drop(held);
}
