#![cfg(target_os = "linux")]

//! HTTP surface tests: per-share status, manifest role filtering +
//! pagination/prefix, per-share rescan, trash role gating and the app bus
//! share lifecycle wiring.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytehive_core::app::{App, AppContext};
use bytehive_core::bus::{BusMessage, MessageBus};
use bytehive_core::config::FrameworkConfig;
use bytehive_core::http::{HttpRequest, HttpResponse};
use bytehive_core::safefs::{write_marker, MarkerState, ShareMarker};
use bytehive_core::shares::ShareStore;
use bytehive_core::users::{AuthContext, AuthMethod, UserStore, GROUP_ADMIN};
use bytehive_core::TrashManager;
use bytehive_filesync::{FileSyncApp, timestamp_id};
use serde_json::{json, Value};

fn tmp_dir(label: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("bh_http_{label}_{:x}", timestamp_id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn user_ctx(username: &str, groups: &[&str]) -> Option<AuthContext> {
    Some(AuthContext {
        username: username.into(),
        display_name: username.into(),
        groups: groups.iter().map(|g| g.to_string()).collect(),
        method: AuthMethod::Session,
    })
}

fn admin() -> Option<AuthContext> {
    user_ctx("admin", &[GROUP_ADMIN, "user"])
}

fn alice() -> Option<AuthContext> {
    user_ctx("alice", &["user"])
}

fn req(
    method: &str,
    sub: &str,
    query: &str,
    body: Option<Value>,
    auth: Option<AuthContext>,
) -> HttpRequest {
    HttpRequest {
        method: method.into(),
        path: format!("/api/filesync{sub}"),
        query: query.into(),
        headers: HashMap::new(),
        body: body
            .map(|v| serde_json::to_vec(&v).unwrap())
            .unwrap_or_default(),
        auth,
    }
}

fn body_json(resp: &HttpResponse) -> Value {
    serde_json::from_slice(&resp.body).unwrap_or(Value::Null)
}

fn make_share_root(parent: &Path, name: &str, id: &str, state: MarkerState) -> PathBuf {
    let root = parent.join(name);
    std::fs::create_dir_all(&root).unwrap();
    write_marker(
        &root,
        &ShareMarker {
            share_id: id.into(),
            state,
        },
    )
    .unwrap();
    root
}

struct Fixture {
    _dir: PathBuf,
    app: Arc<FileSyncApp>,
    bus: Arc<MessageBus>,
    store: Arc<ShareStore>,
    s1: PathBuf,
    s2: PathBuf,
    #[allow(dead_code)]
    s3: PathBuf,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.app.stop();
    }
}

fn fixture(label: &str) -> Fixture {
    let dir = tmp_dir(label);
    let s1 = make_share_root(&dir, "root1", "s1", MarkerState::Bound);
    let s2 = make_share_root(&dir, "root2", "s2", MarkerState::Bound);
    let s3 = make_share_root(&dir, "root3", "s3", MarkerState::Binding);
    std::fs::create_dir_all(s1.join("A/sub")).unwrap();
    std::fs::create_dir_all(s1.join("B")).unwrap();
    std::fs::write(s1.join("A/a1.txt"), b"a1").unwrap();
    std::fs::write(s1.join("A/a2.txt"), b"a2").unwrap();
    std::fs::write(s1.join("A/sub/a3.txt"), b"a3").unwrap();
    std::fs::write(s1.join("B/b.txt"), b"b").unwrap();
    std::fs::write(s1.join("root.txt"), b"r").unwrap();
    std::fs::write(s2.join("s2.txt"), b"s2").unwrap();
    std::fs::write(s3.join("s3.txt"), b"s3").unwrap();

    let cfg_path = dir.join("config.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "[framework]\nhttp_addr = \"127.0.0.1:0\"\n\n\
             [apps.filesync]\nmode = \"server\"\nbind_addr = \"127.0.0.1:0\"\n\n\
             [spaces]\nbase_dirs = [{dir:?}]\n\n\
             [[shares]]\nid = \"s1\"\nname = \"One\"\npath = {s1:?}\nowner = \"admin\"\n\n\
             [[shares]]\nid = \"s2\"\nname = \"Two\"\npath = {s2:?}\nowner = \"admin\"\n\n\
             [[shares]]\nid = \"s3\"\nname = \"Offline\"\npath = {s3:?}\nowner = \"admin\"\n\n\
             [[grants]]\nshare_id = \"s1\"\nprincipal_type = \"user\"\nprincipal = \"alice\"\nrole = \"viewer\"\nprefix = \"A\"\n",
            dir = dir.display().to_string(),
            s1 = s1.display().to_string(),
            s2 = s2.display().to_string(),
            s3 = s3.display().to_string(),
        ),
    )
    .unwrap();
    let cfg = FrameworkConfig::load(&cfg_path).expect("config load");
    let store = ShareStore::from_config(&cfg, Some(cfg_path.clone()));
    let bus = MessageBus::new();
    let (_tx, rx) = crossbeam_channel::unbounded::<()>();
    let ctx = AppContext {
        bus: Arc::clone(&bus),
        config: cfg.app_config("filesync"),
        shutdown: rx,
        auth_service: UserStore::empty(),
        config_path: cfg_path,
        shares: Arc::clone(&store),
    };
    let app = FileSyncApp::new();
    app.start(ctx).expect("filesync server starts from ShareStore without root");

    // Wait for initial scans of the online shares.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let resp = app
            .handle_http(&req("GET", "/status", "", None, admin()))
            .unwrap();
        let j = body_json(&resp);
        let shares = j["shares"].as_array().cloned().unwrap_or_default();
        let s1_files = shares
            .iter()
            .find(|s| s["share_id"] == "s1")
            .and_then(|s| s["file_count"].as_u64())
            .unwrap_or(0);
        let s2_files = shares
            .iter()
            .find(|s| s["share_id"] == "s2")
            .and_then(|s| s["file_count"].as_u64())
            .unwrap_or(0);
        if s1_files == 5 && s2_files == 1 {
            break;
        }
        assert!(Instant::now() < deadline, "initial scans did not finish: {j}");
        std::thread::sleep(Duration::from_millis(30));
    }

    Fixture {
        _dir: dir,
        app,
        bus,
        store,
        s1,
        s2,
        s3,
    }
}

#[test]
fn http_manifest_role_filtering_prefix_pagination_and_status() {
    let fx = fixture("manifest");

    // Status is per-share: admin sees all three shares (offline marker reported).
    let resp = fx
        .app
        .handle_http(&req("GET", "/status", "", None, admin()))
        .unwrap();
    assert_eq!(resp.status, 200);
    let j = body_json(&resp);
    let shares = j["shares"].as_array().unwrap();
    assert_eq!(shares.len(), 3);
    let s3 = shares.iter().find(|s| s["share_id"] == "s3").unwrap();
    assert_eq!(s3["offline"], true, "binding marker must report offline");
    let s1 = shares.iter().find(|s| s["share_id"] == "s1").unwrap();
    assert_eq!(s1["offline"], false);
    assert_eq!(s1["file_count"], 5);

    // Alice sees only the share she can read, with role viewer.
    let resp = fx
        .app
        .handle_http(&req("GET", "/status", "", None, alice()))
        .unwrap();
    assert_eq!(resp.status, 200);
    let j = body_json(&resp);
    let shares = j["shares"].as_array().unwrap();
    assert_eq!(shares.len(), 1);
    assert_eq!(shares[0]["share_id"], "s1");
    assert_eq!(shares[0]["role"], "viewer");

    // Unauthenticated status is 401.
    assert_eq!(
        fx.app
            .handle_http(&req("GET", "/status", "", None, None))
            .unwrap()
            .status,
        401
    );

    // Multiple shares require an explicit share= selector.
    assert_eq!(
        fx.app
            .handle_http(&req("GET", "/manifest", "", None, alice()))
            .unwrap()
            .status,
        400
    );

    // Alice's manifest only includes the A prefix (plus its bare ancestor A),
    // never B/root.txt.
    let resp = fx
        .app
        .handle_http(&req("GET", "/manifest", "share=s1", None, alice()))
        .unwrap();
    assert_eq!(resp.status, 200);
    let j = body_json(&resp);
    let paths: Vec<String> = j["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap().to_string())
        .collect();
    assert!(paths.contains(&"A".to_string()));
    assert!(paths.contains(&"A/a1.txt".to_string()));
    assert!(paths.contains(&"A/a2.txt".to_string()));
    assert!(paths.contains(&"A/sub/a3.txt".to_string()));
    assert!(paths.iter().all(|p| p == "A" || p.starts_with("A/")));
    assert!(!paths.iter().any(|p| p.starts_with("B")));
    assert!(!paths.contains(&"root.txt".to_string()));
    assert_eq!(j["next_cursor"], Value::Null);

    // Pagination via limit + next_cursor yields every visible entry exactly once.
    let mut all = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..10 {
        let q = match &cursor {
            Some(c) => format!("share=s1&limit=2&cursor={c}"),
            None => "share=s1&limit=2".to_string(),
        };
        let resp = fx
            .app
            .handle_http(&req("GET", "/manifest", &q, None, alice()))
            .unwrap();
        assert_eq!(resp.status, 200);
        let j = body_json(&resp);
        let page: Vec<String> = j["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["path"].as_str().unwrap().to_string())
            .collect();
        assert!(page.len() <= 2);
        all.extend(page);
        cursor = j["next_cursor"].as_str().map(|s| s.to_string());
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(all.len(), 5, "all visible entries paged: {all:?}");
    let mut sorted = all.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), all.len());
    assert!(sorted.iter().all(|p| p == "A" || p.starts_with("A/")));

    // Prefix filtering.
    let resp = fx
        .app
        .handle_http(&req(
            "GET",
            "/manifest",
            "share=s1&prefix=A/sub",
            None,
            alice(),
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
    let j = body_json(&resp);
    let paths: Vec<String> = j["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(paths, vec!["A/sub".to_string(), "A/sub/a3.txt".to_string()]);

    // Share B/offline share are forbidden to Alice (no grant there).
    assert_eq!(
        fx.app
            .handle_http(&req("GET", "/manifest", "share=s2", None, alice()))
            .unwrap()
            .status,
        403
    );
    assert_eq!(
        fx.app
            .handle_http(&req("GET", "/manifest", "share=s3", None, alice()))
            .unwrap()
            .status,
        403
    );

    // Admin sees B and root.txt on s1; unknown share -> 404.
    let resp = fx
        .app
        .handle_http(&req("GET", "/manifest", "share=s1", None, admin()))
        .unwrap();
    assert_eq!(resp.status, 200);
    let j = body_json(&resp);
    let paths: Vec<String> = j["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap().to_string())
        .collect();
    assert!(paths.contains(&"B/b.txt".to_string()));
    assert!(paths.contains(&"root.txt".to_string()));
    assert_eq!(
        fx.app
            .handle_http(&req("GET", "/manifest", "share=nope", None, admin()))
            .unwrap()
            .status,
        404
    );
}

#[test]
fn http_rescan_and_trash_are_per_share_and_role_gated() {
    let fx = fixture("trash");

    // Seed one trash entry in each share.
    for (root, rel) in [(&fx.s1, "A/trashed.txt"), (&fx.s2, "s2-trash.txt")] {
        let full = root.join(rel);
        std::fs::write(&full, b"trash").unwrap();
        let tm = TrashManager::new(root.to_path_buf(), None);
        tm.move_to_trash(&full, Path::new(rel), "tester").unwrap();
    }

    // Viewer sees an empty trash and cannot rescan/purge/restore/delete.
    let resp = fx
        .app
        .handle_http(&req("GET", "/trash", "share=s1", None, alice()))
        .unwrap();
    assert_eq!(resp.status, 200);
    assert!(body_json(&resp)["entries"].as_array().unwrap().is_empty());
    assert_eq!(
        fx.app
            .handle_http(&req("POST", "/rescan", "share=s1", None, alice()))
            .unwrap()
            .status,
        403
    );
    assert_eq!(
        fx.app
            .handle_http(&req("GET", "/trash", "share=s2", None, alice()))
            .unwrap()
            .status,
        403
    );

    // Admin trash listings are share-scoped.
    let resp = fx
        .app
        .handle_http(&req("GET", "/trash", "share=s1", None, admin()))
        .unwrap();
    assert_eq!(resp.status, 200);
    let j = body_json(&resp);
    let entries = j["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["share_id"], "s1");
    assert_eq!(entries[0]["original_path"], "A/trashed.txt");
    let s1_trash_id = entries[0]["id"].as_str().unwrap().to_string();

    let resp = fx
        .app
        .handle_http(&req("GET", "/trash", "share=s2", None, admin()))
        .unwrap();
    assert_eq!(resp.status, 200);
    let j = body_json(&resp);
    let entries = j["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["share_id"], "s2");
    assert_eq!(entries[0]["original_path"], "s2-trash.txt");

    // Admin rescan works per share and reports the share id.
    let resp = fx
        .app
        .handle_http(&req("POST", "/rescan", "share=s1", None, admin()))
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(body_json(&resp)["share_id"], "s1");

    // Viewer purge/restore/empty denied.
    let restore = format!("/trash/{s1_trash_id}/restore");
    assert_eq!(
        fx.app
            .handle_http(&req("POST", &restore, "share=s1", Some(json!({})), alice()))
            .unwrap()
            .status,
        403
    );
    let purge = format!("/trash/{s1_trash_id}");
    assert_eq!(
        fx.app
            .handle_http(&req("DELETE", &purge, "share=s1", None, alice()))
            .unwrap()
            .status,
        403
    );
    assert_eq!(
        fx.app
            .handle_http(&req("DELETE", "/trash", "share=s1", None, alice()))
            .unwrap()
            .status,
        403
    );
    assert_eq!(
        fx.app
            .handle_http(&req("POST", "/trash/purge-expired", "share=s1", None, alice()))
            .unwrap()
            .status,
        403
    );

    // Admin purge only affects s1's trash; s2's entry remains.
    let resp = fx
        .app
        .handle_http(&req("DELETE", &purge, "share=s1", None, admin()))
        .unwrap();
    assert_eq!(resp.status, 200);
    let resp = fx
        .app
        .handle_http(&req("GET", "/trash", "share=s2", None, admin()))
        .unwrap();
    assert_eq!(body_json(&resp)["entries"].as_array().unwrap().len(), 1);
}

#[test]
fn app_bus_share_created_deleted_wiring() {
    let fx = fixture("bus");
    // Admin status has s1, s2, s3 initially.
    let count_shares = |fx: &Fixture| -> usize {
        body_json(
            &fx.app
                .handle_http(&req("GET", "/status", "", None, admin()))
                .unwrap(),
        )["shares"]
            .as_array()
            .unwrap()
            .len()
    };
    assert_eq!(count_shares(&fx), 3);

    // Create a share via ShareStore (writes marker binding->bound) and emit
    // the share.created bus event; FileSyncApp must build/register its engine.
    let new_path = fx._dir.join("root4");
    let new_share = fx
        .store
        .create_share("Four", &new_path, "admin")
        .expect("create share");
    std::fs::write(new_path.join("four.txt"), b"4").unwrap();
    let msg = Arc::new(BusMessage {
        id: 1,
        source: "test".into(),
        topic: "share.created".into(),
        payload: json!({ "share_id": new_share.id, "name": new_share.name }),
        timestamp_ms: 0,
    });
    fx.app.on_message(&msg);

    // Engine is registered and scans the new share (status offline=false).
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let resp = fx
            .app
            .handle_http(&req("GET", "/status", "", None, admin()))
            .unwrap();
        let j = body_json(&resp);
        let entry = j["shares"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["share_id"] == new_share.id.as_str())
            .cloned();
        if let Some(e) = entry {
            if e["offline"] == false && e["file_count"] == 1 {
                break;
            }
        }
        assert!(Instant::now() < deadline, "new share engine not visible: {j}");
        std::thread::sleep(Duration::from_millis(30));
    }

    // Delete the share and emit share.deleted; engine is unregistered.
    fx.store.delete_share(&new_share.id).unwrap();
    let msg = Arc::new(BusMessage {
        id: 2,
        source: "test".into(),
        topic: "share.deleted".into(),
        payload: json!({ "share_id": new_share.id }),
        timestamp_ms: 0,
    });
    fx.app.on_message(&msg);
    assert_eq!(count_shares(&fx), 3);

    // Grant events are wired (recompute access should not panic on no peers).
    let _ = fx.bus;
    let msg = Arc::new(BusMessage {
        id: 3,
        source: "test".into(),
        topic: "grant_added".into(),
        payload: json!({ "share_id": "s1" }),
        timestamp_ms: 0,
    });
    fx.app.on_message(&msg);
    let msg = Arc::new(BusMessage {
        id: 4,
        source: "test".into(),
        topic: "grant_revoked".into(),
        payload: json!({ "share_id": "s1" }),
        timestamp_ms: 0,
    });
    fx.app.on_message(&msg);
}
