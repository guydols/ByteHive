//! Client device bind requests (`POST /api/filesync/client-requests`) and
//! canonical `security.known_client.*` bus events.

use bytehive_core::app::{App, AppContext};
use bytehive_core::bus::{BusMessage, BusReceiver, MessageBus};
use bytehive_core::config::FrameworkConfig;
use bytehive_core::http::{HttpRequest, HttpResponse};
use bytehive_core::safefs::{write_marker, MarkerState, ShareMarker};
use bytehive_core::users::{AuthContext, AuthMethod, UserStore, GROUP_ADMIN};
use bytehive_core::ShareStore;
use bytehive_filesync::{ClientStatus, FileSyncApp, KnownClients};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

const FP: &str = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";

fn ctx_user(username: &str, groups: &[&str]) -> Option<AuthContext> {
    Some(AuthContext {
        username: username.into(),
        display_name: username.into(),
        groups: groups.iter().map(|g| g.to_string()).collect(),
        method: AuthMethod::Session,
    })
}

fn admin() -> Option<AuthContext> {
    ctx_user("admin", &[GROUP_ADMIN, "user"])
}

fn alice() -> Option<AuthContext> {
    ctx_user("alice", &["user"])
}

fn bob() -> Option<AuthContext> {
    ctx_user("bob", &["user"])
}

fn req(method: &str, sub: &str, body: &str, auth: Option<AuthContext>) -> HttpRequest {
    HttpRequest {
        method: method.into(),
        path: format!("/api/filesync{sub}"),
        query: String::new(),
        headers: HashMap::new(),
        body: body.as_bytes().to_vec(),
        auth,
    }
}

fn body_json(resp: &HttpResponse) -> serde_json::Value {
    serde_json::from_slice(&resp.body).unwrap_or(serde_json::Value::Null)
}

struct ServerFixture {
    _tmp: tempfile::TempDir,
    app: Arc<FileSyncApp>,
    bus: Arc<MessageBus>,
    cfg: PathBuf,
}

impl Drop for ServerFixture {
    fn drop(&mut self) {
        self.app.stop();
    }
}

fn server_fixture(
    name: &str,
    setup: impl FnOnce(&mut KnownClients),
) -> ServerFixture {
    let tmp = tempfile::Builder::new()
        .prefix(&format!("bh_req_{name}_"))
        .tempdir()
        .unwrap();
    let root = tmp.path().join("root");
    std::fs::create_dir_all(&root).unwrap();
    write_marker(
        &root,
        &ShareMarker {
            share_id: "s1".into(),
            state: MarkerState::Bound,
        },
    )
    .unwrap();
    let cfg_path = tmp.path().join("config.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "[framework]\nhttp_addr = \"127.0.0.1:0\"\n\n\
             [apps.filesync]\nmode = \"server\"\nbind_addr = \"127.0.0.1:0\"\n\n\
             [[shares]]\nid = \"s1\"\nname = \"root\"\npath = {:?}\nowner = \"admin\"\n",
            root.display().to_string()
        ),
    )
    .unwrap();

    let mut kc = KnownClients::load_from_config(&cfg_path);
    setup(&mut kc);

    let cfg = FrameworkConfig::load(&cfg_path).expect("config loads");
    let shares = ShareStore::from_config(&cfg, None);
    let (_tx, rx) = crossbeam_channel::unbounded::<()>();
    let bus = MessageBus::new();
    let ctx = AppContext {
        bus: Arc::clone(&bus),
        config: cfg.app_config("filesync"),
        shutdown: rx,
        auth_service: UserStore::empty(),
        config_path: cfg_path.clone(),
        shares,
    };
    let app = FileSyncApp::new();
    app.start(ctx).expect("filesync starts in server mode");
    ServerFixture {
        _tmp: tmp,
        app,
        bus,
        cfg: cfg_path,
    }
}

struct ClientModeFixture {
    _tmp: tempfile::TempDir,
    app: Arc<FileSyncApp>,
}

impl Drop for ClientModeFixture {
    fn drop(&mut self) {
        self.app.stop();
    }
}

fn write_marked_root(root: &Path, id: &str) {
    std::fs::create_dir_all(root).unwrap();
    write_marker(
        root,
        &ShareMarker {
            share_id: id.into(),
            state: MarkerState::Bound,
        },
    )
    .unwrap();
}

fn client_mode_fixture() -> ClientModeFixture {
    let tmp = tempfile::Builder::new()
        .prefix("bh_req_client_")
        .tempdir()
        .unwrap();
    let local = tmp.path().join("local");
    write_marked_root(&local, "s1");
    let share_root = tmp.path().join("share_root");
    write_marked_root(&share_root, "s1");
    let cfg_path = tmp.path().join("config.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "[framework]\nhttp_addr = \"127.0.0.1:0\"\n\n\
             [apps.filesync]\nmode = \"client\"\n\n\
             [[apps.filesync.shares]]\nname = \"Docs\"\nserver_addr = \"127.0.0.1:1\"\nlocal = {local:?}\nshare_id = \"s1\"\n\n\
             [[shares]]\nid = \"s1\"\nname = \"Docs\"\npath = {share_root:?}\nowner = \"admin\"\n",
            local = local.display().to_string(),
            share_root = share_root.display().to_string(),
        ),
    )
    .unwrap();
    let cfg = FrameworkConfig::load(&cfg_path).expect("config loads");
    let shares = ShareStore::from_config(&cfg, None);
    let (_tx, rx) = crossbeam_channel::unbounded::<()>();
    let ctx = AppContext {
        bus: MessageBus::new(),
        config: cfg.app_config("filesync"),
        shutdown: rx,
        auth_service: UserStore::empty(),
        config_path: cfg_path,
        shares,
    };
    let app = FileSyncApp::new();
    app.start(ctx).expect("filesync starts in client mode");
    ClientModeFixture { _tmp: tmp, app }
}

fn drain(rx: &BusReceiver) -> Vec<Arc<BusMessage>> {
    let mut out = Vec::new();
    while let Ok(m) = rx.try_recv() {
        out.push(m);
    }
    out
}

// ---------------------------------------------------------------------------
// Auth + admin-gate exemption
// ---------------------------------------------------------------------------

#[test]
fn client_request_requires_auth_and_allows_non_admin() {
    let fx = server_fixture("auth", |_| {});
    let body = format!(r#"{{"fingerprint":"{FP}","node_id":"node-auth"}}"#);

    let r = fx
        .app
        .handle_http(&req("POST", "/client-requests", &body, None))
        .unwrap();
    assert_eq!(r.status, 401);
    let v = body_json(&r);
    assert!(v["error"].is_string(), "{v}");
    assert!(
        KnownClients::load_from_config(&fx.cfg).get(FP).is_none(),
        "unauthorized request must not mutate known clients"
    );

    // Regular non-admin user is allowed (route is excluded from admin gate).
    let r = fx
        .app
        .handle_http(&req("POST", "/client-requests", &body, alice()))
        .unwrap();
    assert_eq!(r.status, 200, "body: {}", String::from_utf8_lossy(&r.body));
    let v = body_json(&r);
    assert_eq!(v["ok"], true);
    assert_eq!(v["status"], "pending");
    assert_eq!(v["requested_user"], "alice");
    assert!(v["bound_user"].is_null());

    let disk = KnownClients::load_from_config(&fx.cfg);
    let c = disk.get(FP).expect("client persisted");
    assert_eq!(c.status, ClientStatus::Pending);
    assert_eq!(c.node_id, "node-auth");
    assert_eq!(c.addr, "");
    assert_eq!(c.label, "");
    assert_eq!(c.bound_user, None);
    assert_eq!(c.requested_user.as_deref(), Some("alice"));
    assert!(c.first_seen_ms > 0);
    assert!(c.last_seen_ms >= c.first_seen_ms);
}

// ---------------------------------------------------------------------------
// Body / field validation
// ---------------------------------------------------------------------------

#[test]
fn client_request_validates_fingerprint_node_id_and_body() {
    let fx = server_fixture("validate", |_| {});
    let non_hex = "g".repeat(64);
    let long_node = "n".repeat(129);
    let body_missing_node = format!(r#"{{"fingerprint":"{FP}"}}"#);
    let bad_cases = vec![
        "not json".to_string(),
        r#"{"fingerprint":"short","node_id":"node"}"#.to_string(),
        format!(r#"{{"fingerprint":"{non_hex}","node_id":"node"}}"#),
        format!(r#"{{"fingerprint":"{FP}","node_id":""}}"#),
        format!(r#"{{"fingerprint":"{FP}","node_id":"   "}}"#),
        format!(r#"{{"fingerprint":"{FP}","node_id":"bad\nnode"}}"#),
        format!(r#"{{"fingerprint":"{FP}","node_id":"{long_node}"}}"#),
        format!(r#"{{"fingerprint":"{FP}","node_id":123}}"#),
        r#"{"node_id":"node"}"#.to_string(),
        body_missing_node,
    ];
    for body in bad_cases {
        let r = fx
            .app
            .handle_http(&req("POST", "/client-requests", &body, alice()))
            .unwrap();
        assert_eq!(
            r.status,
            400,
            "body={body} resp={}",
            String::from_utf8_lossy(&r.body)
        );
        assert!(body_json(&r)["error"].is_string(), "body={body}");
    }
    assert!(KnownClients::load_from_config(&fx.cfg).get(FP).is_none());

    // Trimming + lowercase normalization; exactly 128-char node id accepted.
    let upper_fp = FP.to_ascii_uppercase();
    let max_node = "n".repeat(128);
    let body = format!(r#"{{"fingerprint":"  {upper_fp}  ","node_id":"  {max_node}  "}}"#);
    let r = fx
        .app
        .handle_http(&req("POST", "/client-requests", &body, alice()))
        .unwrap();
    assert_eq!(r.status, 200, "body: {}", String::from_utf8_lossy(&r.body));
    let disk = KnownClients::load_from_config(&fx.cfg);
    let c = disk.get(FP).expect("normalized fingerprint stored");
    assert_eq!(c.node_id, max_node);
    assert_eq!(c.requested_user.as_deref(), Some("alice"));
}

// ---------------------------------------------------------------------------
// Pending update / Allowed+Rejected unchanged
// ---------------------------------------------------------------------------

#[test]
fn client_request_updates_pending_and_preserves_allowed_rejected() {
    let fp_pending = FP;
    let fp_allowed = "b".repeat(64);
    let fp_rejected = "c".repeat(64);
    let fx = server_fixture("states", |kc| {
        assert!(kc.upsert_pending("node-allowed", &fp_allowed, "10.0.0.1:1"));
        assert!(kc.set_status(&fp_allowed, ClientStatus::Allowed));
        assert!(kc.set_bound_user(&fp_allowed, Some("admin".into())));
        assert!(kc.upsert_pending("node-rejected", &fp_rejected, "10.0.0.2:1"));
        assert!(kc.set_status(&fp_rejected, ClientStatus::Rejected));
    });

    let body = |fp: &str, node: &str| {
        format!(r#"{{"fingerprint":"{fp}","node_id":"{node}"}}"#)
    };

    // Create pending as alice.
    let r = fx
        .app
        .handle_http(&req(
            "POST",
            "/client-requests",
            &body(fp_pending, "node-p"),
            alice(),
        ))
        .unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(body_json(&r)["requested_user"], "alice");

    // Original requester repeating the request is allowed (no change).
    let r = fx
        .app
        .handle_http(&req(
            "POST",
            "/client-requests",
            &body(fp_pending, "ignored-node"),
            alice(),
        ))
        .unwrap();
    assert_eq!(r.status, 200);
    let v = body_json(&r);
    assert_eq!(v["status"], "pending");
    assert_eq!(v["requested_user"], "alice");

    // Another signed-in user who knows the fingerprint is rejected and the
    // pending record stays untouched.
    let r = fx
        .app
        .handle_http(&req(
            "POST",
            "/client-requests",
            &body(fp_pending, "ignored-node"),
            bob(),
        ))
        .unwrap();
    assert_eq!(r.status, 403);
    let c = KnownClients::load_from_config(&fx.cfg)
        .get(fp_pending)
        .unwrap()
        .clone();
    assert_eq!(c.requested_user.as_deref(), Some("alice"));
    assert_eq!(c.node_id, "node-p");

    // Admin may update the pending request.
    let r = fx
        .app
        .handle_http(&req(
            "POST",
            "/client-requests",
            &body(fp_pending, "ignored-node"),
            admin(),
        ))
        .unwrap();
    assert_eq!(r.status, 200);
    let v = body_json(&r);
    assert_eq!(v["status"], "pending");
    assert_eq!(v["requested_user"], "admin");
    let c = KnownClients::load_from_config(&fx.cfg)
        .get(fp_pending)
        .unwrap()
        .clone();
    assert_eq!(c.requested_user.as_deref(), Some("admin"));
    assert_eq!(c.node_id, "node-p");

    // Allowed client: unchanged, returns current status.
    let r = fx
        .app
        .handle_http(&req(
            "POST",
            "/client-requests",
            &body(&fp_allowed, "other-node"),
            bob(),
        ))
        .unwrap();
    assert_eq!(r.status, 200);
    let v = body_json(&r);
    assert_eq!(v["status"], "allowed");
    assert!(v["requested_user"].is_null());
    assert_eq!(v["bound_user"], "admin");
    let disk = KnownClients::load_from_config(&fx.cfg);
    let c = disk.get(&fp_allowed).unwrap();
    assert_eq!(c.status, ClientStatus::Allowed);
    assert_eq!(c.bound_user.as_deref(), Some("admin"));
    assert_eq!(c.requested_user, None);

    // Rejected client: unchanged, returns current status.
    let r = fx
        .app
        .handle_http(&req(
            "POST",
            "/client-requests",
            &body(&fp_rejected, "other-node"),
            bob(),
        ))
        .unwrap();
    assert_eq!(r.status, 200);
    let v = body_json(&r);
    assert_eq!(v["status"], "rejected");
    assert!(v["requested_user"].is_null());
    let c = KnownClients::load_from_config(&fx.cfg)
        .get(&fp_rejected)
        .unwrap()
        .clone();
    assert_eq!(c.status, ClientStatus::Rejected);
    assert_eq!(c.requested_user, None);
}

// ---------------------------------------------------------------------------
// Client mode
// ---------------------------------------------------------------------------

#[test]
fn client_request_in_client_mode_is_400_after_auth() {
    let fx = client_mode_fixture();
    let body = format!(r#"{{"fingerprint":"{FP}","node_id":"node"}}"#);

    let r = fx
        .app
        .handle_http(&req("POST", "/client-requests", &body, None))
        .unwrap();
    assert_eq!(r.status, 401);

    let r = fx
        .app
        .handle_http(&req("POST", "/client-requests", &body, alice()))
        .unwrap();
    assert_eq!(r.status, 400);
    let v = body_json(&r);
    assert!(
        v["error"].as_str().unwrap_or("").contains("server mode"),
        "{v}"
    );
}

// ---------------------------------------------------------------------------
// Canonical security.known_client.* events
// ---------------------------------------------------------------------------

#[test]
fn known_client_events_use_canonical_topics_and_payloads() {
    let fx = server_fixture("events", |_| {});
    let rx = fx.bus.subscribe("security.known_client.*", 64);
    let body = format!(r#"{{"fingerprint":"{FP}","node_id":"node-evt"}}"#);

    // 1. Creating a pending request emits security.known_client.pending.
    let r = fx
        .app
        .handle_http(&req("POST", "/client-requests", &body, alice()))
        .unwrap();
    assert_eq!(r.status, 200);
    let events = drain(&rx);
    assert_eq!(events.len(), 1, "events: {events:?}");
    let ev = &events[0];
    assert_eq!(ev.source, "filesync");
    assert_eq!(ev.topic, "security.known_client.pending");
    assert_eq!(ev.payload["fingerprint"], FP);
    assert_eq!(ev.payload["node_id"], "node-evt");
    assert_eq!(ev.payload["label"], "");
    assert_eq!(ev.payload["addr"], "");
    assert_eq!(ev.payload["requested_user"], "alice");
    assert_eq!(ev.payload["actor"], "alice");

    // 2. Repeating the same request is a no-op (no event).
    let r = fx
        .app
        .handle_http(&req("POST", "/client-requests", &body, alice()))
        .unwrap();
    assert_eq!(r.status, 200);
    assert!(drain(&rx).is_empty());

    // 3. Another signed-in user cannot change the pending request: rejected,
    //    record untouched, no event.
    let r = fx
        .app
        .handle_http(&req("POST", "/client-requests", &body, bob()))
        .unwrap();
    assert_eq!(r.status, 403);
    assert!(drain(&rx).is_empty(), "rejected overwrite must not emit an event");
    assert_eq!(
        KnownClients::load_from_config(&fx.cfg)
            .get(FP)
            .unwrap()
            .requested_user
            .as_deref(),
        Some("alice")
    );

    // 4. Admin may change requested_user; emits pending with the admin actor.
    let r = fx
        .app
        .handle_http(&req("POST", "/client-requests", &body, admin()))
        .unwrap();
    assert_eq!(r.status, 200);
    let events = drain(&rx);
    assert_eq!(events.len(), 1, "events: {events:?}");
    assert_eq!(events[0].topic, "security.known_client.pending");
    assert_eq!(events[0].payload["requested_user"], "admin");
    assert_eq!(events[0].payload["actor"], "admin");

    // 5. Approve (omitted bound_user defaults to requested_user) emits approved.
    let approve_path = format!("/known-clients/{FP}/approve");
    let r = fx
        .app
        .handle_http(&req("POST", &approve_path, "", admin()))
        .unwrap();
    assert_eq!(r.status, 200);
    let events = drain(&rx);
    assert_eq!(events.len(), 1, "events: {events:?}");
    let ev = &events[0];
    assert_eq!(ev.source, "filesync");
    assert_eq!(ev.topic, "security.known_client.approved");
    assert_eq!(ev.payload["fingerprint"], FP);
    assert_eq!(ev.payload["node_id"], "node-evt");
    assert_eq!(ev.payload["bound_user"], "admin");
    assert_eq!(ev.payload["requested_user"], "admin");
    assert_eq!(ev.payload["actor"], "admin");

    // 5. Label change emits updated.
    let label_path = format!("/known-clients/{FP}/label");
    let r = fx
        .app
        .handle_http(&req(
            "POST",
            &label_path,
            r#"{"label":"Work Laptop"}"#,
            admin(),
        ))
        .unwrap();
    assert_eq!(r.status, 200);
    let events = drain(&rx);
    assert_eq!(events.len(), 1, "events: {events:?}");
    let ev = &events[0];
    assert_eq!(ev.source, "filesync");
    assert_eq!(ev.topic, "security.known_client.updated");
    assert_eq!(ev.payload["fingerprint"], FP);
    assert_eq!(ev.payload["node_id"], "node-evt");
    assert_eq!(ev.payload["label"], "Work Laptop");
    assert_eq!(ev.payload["actor"], "admin");

    // 6. Reject emits rejected.
    let reject_path = format!("/known-clients/{FP}/reject");
    let r = fx
        .app
        .handle_http(&req("POST", &reject_path, "", admin()))
        .unwrap();
    assert_eq!(r.status, 200);
    let events = drain(&rx);
    assert_eq!(events.len(), 1, "events: {events:?}");
    let ev = &events[0];
    assert_eq!(ev.source, "filesync");
    assert_eq!(ev.topic, "security.known_client.rejected");
    assert_eq!(ev.payload["fingerprint"], FP);
    assert_eq!(ev.payload["node_id"], "node-evt");
    assert_eq!(ev.payload["actor"], "admin");

    // 7. Delete emits revoked.
    let delete_path = format!("/known-clients/{FP}");
    let r = fx
        .app
        .handle_http(&req("DELETE", &delete_path, "", admin()))
        .unwrap();
    assert_eq!(r.status, 200);
    let events = drain(&rx);
    assert_eq!(events.len(), 1, "events: {events:?}");
    let ev = &events[0];
    assert_eq!(ev.source, "filesync");
    assert_eq!(ev.topic, "security.known_client.revoked");
    assert_eq!(ev.payload["fingerprint"], FP);
    assert_eq!(ev.payload["node_id"], "node-evt");
    assert_eq!(ev.payload["actor"], "admin");
    assert!(KnownClients::load_from_config(&fx.cfg).get(FP).is_none());
}
