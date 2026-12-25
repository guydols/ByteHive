use bytehive_core::bus::BusMessage;
use bytehive_core::users::{AuthContext, AuthMethod, UserStore};
use bytehive_core::{
    App, AppRegistry, FrameworkConfig, HttpRequest, HttpResponse, MessageBus, ShareDef,
    ShareStore,
};
use bytehive_filebrowser::{FileBrowserApp, PublicLink};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;

struct Running {
    registry: Arc<AppRegistry>,
    app: Arc<FileBrowserApp>,
    _shares: Arc<ShareStore>,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.registry.stop_all();
    }
}

fn start_in(config_dir: &Path, cfg: &FrameworkConfig, bus: Arc<MessageBus>) -> Running {
    let shares = ShareStore::from_config(cfg, None);
    let config_path = config_dir.join("config.toml");
    let registry = AppRegistry::new(
        bus,
        Arc::new(cfg.clone()),
        UserStore::empty(),
        config_path,
        Arc::clone(&shares),
    );
    let app = FileBrowserApp::new(cfg);
    registry.register(app.clone()).unwrap();
    Running {
        registry,
        app,
        _shares: shares,
    }
}

fn auth(username: &str, groups: &[&str]) -> AuthContext {
    AuthContext {
        username: username.into(),
        display_name: username.into(),
        groups: groups.iter().map(|g| g.to_string()).collect(),
        method: AuthMethod::Session,
    }
}

fn owner() -> AuthContext {
    auth("owner", &["user"])
}

fn share_def(id: &str, name: &str, path: &Path, owner: &str) -> ShareDef {
    ShareDef {
        id: id.into(),
        name: name.into(),
        path: path.to_string_lossy().into_owned(),
        owner: owner.into(),
    }
}

fn req(
    method: &str,
    path: &str,
    query: &str,
    body: Option<Value>,
    auth: Option<AuthContext>,
) -> HttpRequest {
    HttpRequest {
        method: method.into(),
        path: path.into(),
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

fn body_bytes(resp: HttpResponse) -> Vec<u8> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(resp.collect_body(256 * 1024 * 1024))
        .unwrap()
}

fn body_text(resp: &HttpResponse) -> String {
    String::from_utf8_lossy(&resp.body).into_owned()
}

fn write_file(path: &Path, contents: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, contents).unwrap();
}

fn create_link(app: &FileBrowserApp, share: &str, prefix: &str) -> String {
    let resp = app
        .handle_http(&req(
            "POST",
            "/api/filebrowser/share",
            "",
            Some(json!({"share": share, "prefix": prefix})),
            Some(owner()),
        ))
        .unwrap();
    assert_eq!(
        resp.status,
        200,
        "create link {share}:{prefix} failed: {}",
        body_text(&resp)
    );
    body_json(&resp)["token"].as_str().unwrap().to_string()
}

fn deliver(app: &FileBrowserApp, topic: &str, payload: Value) {
    let msg = Arc::new(BusMessage {
        id: 1,
        source: "test".into(),
        topic: topic.into(),
        payload,
        timestamp_ms: 0,
    });
    app.on_message(&msg);
}

fn persisted_links(config_dir: &Path) -> Vec<PublicLink> {
    let raw = std::fs::read(config_dir.join("filebrowser_links.json")).unwrap_or_default();
    serde_json::from_slice(&raw).unwrap_or_default()
}

fn persisted_tokens(config_dir: &Path) -> Vec<String> {
    let mut tokens: Vec<String> = persisted_links(config_dir)
        .into_iter()
        .map(|l| l.token)
        .collect();
    tokens.sort();
    tokens
}

fn drain_topics(rx: &bytehive_core::bus::BusReceiver) -> Vec<String> {
    let mut topics = Vec::new();
    while let Ok(msg) = rx.try_recv() {
        topics.push(msg.topic.clone());
    }
    topics
}

fn wait_until(mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while !cond() {
        assert!(Instant::now() < deadline, "condition not reached in time");
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn filesync_delete_and_rename_events_maintain_links_and_persist() {
    let root1 = TempDir::new().unwrap();
    let root2 = TempDir::new().unwrap();
    write_file(&root1.path().join("dir/a.txt"), b"a");
    write_file(&root1.path().join("old.txt"), b"old");
    write_file(&root1.path().join("keep.txt"), b"keep");
    write_file(&root1.path().join("unrelated.txt"), b"unrelated");
    write_file(&root1.path().join("tree/sub.txt"), b"sub");
    write_file(&root2.path().join("f.txt"), b"s2");
    let cfg = FrameworkConfig {
        shares: vec![
            share_def("s1", "One", root1.path(), "owner"),
            share_def("s2", "Two", root2.path(), "owner"),
        ],
        ..Default::default()
    };
    let config_dir = TempDir::new().unwrap();
    let bus = MessageBus::new();
    let rx = bus.sub("*");
    let running = start_in(config_dir.path(), &cfg, Arc::clone(&bus));

    let tok_old = create_link(&running.app, "s1", "old.txt");
    let tok_dir = create_link(&running.app, "s1", "dir");
    let tok_dira = create_link(&running.app, "s1", "dir/a.txt");
    let tok_keep = create_link(&running.app, "s1", "keep.txt");
    let tok_unrelated = create_link(&running.app, "s1", "unrelated.txt");
    let tok_tree = create_link(&running.app, "s1", "tree");
    let tok_tree_sub = create_link(&running.app, "s1", "tree/sub.txt");
    let tok_s2 = create_link(&running.app, "s2", "f.txt");
    let _ = drain_topics(&rx);

    // Publish through the bus to verify subscription wiring. Multiple paths
    // are processed in one event/persist; leading slashes are normalized.
    bus.publish(
        "filesync",
        "filesync.file_deleted",
        json!({"share_id": "s1", "paths": ["/dir", "/keep.txt"]}),
    );
    wait_until(|| {
        let shares = running.app.shares.read();
        !shares.contains_key(&tok_dir)
            && !shares.contains_key(&tok_dira)
            && !shares.contains_key(&tok_keep)
    });
    {
        let shares = running.app.shares.read();
        for tok in [&tok_dir, &tok_dira, &tok_keep] {
            assert!(!shares.contains_key(tok));
        }
        for tok in [
            &tok_old,
            &tok_unrelated,
            &tok_tree,
            &tok_tree_sub,
            &tok_s2,
        ] {
            assert!(shares.contains_key(tok), "unexpectedly removed {tok}");
        }
    }
    let tokens = persisted_tokens(config_dir.path());
    assert!(!tokens.contains(&tok_dir));
    assert!(!tokens.contains(&tok_dira));
    assert!(!tokens.contains(&tok_keep));
    assert!(tokens.contains(&tok_old));
    assert!(tokens.contains(&tok_unrelated));
    assert!(tokens.contains(&tok_tree));
    assert!(tokens.contains(&tok_tree_sub));
    assert!(tokens.contains(&tok_s2));

    // No filebrowser.* (or security.share.revoked) events are re-published.
    let topics = drain_topics(&rx);
    assert!(
        topics
            .iter()
            .all(|t| !t.starts_with("filebrowser.") && t != "security.share.revoked"),
        "unexpected emitted events: {topics:?}"
    );

    // File rename moves the link path/prefix/name.
    std::fs::rename(root1.path().join("old.txt"), root1.path().join("renamed.txt")).unwrap();
    write_file(&root1.path().join("renamed.txt"), b"renamed body");
    deliver(
        &running.app,
        "filesync.file_renamed",
        json!({"share_id": "s1", "from": "/old.txt", "to": "/renamed.txt"}),
    );
    {
        let shares = running.app.shares.read();
        let link = shares.get(&tok_old).unwrap();
        assert_eq!(link.path, "renamed.txt");
        assert_eq!(link.prefix, "renamed.txt");
        assert_eq!(link.name, "renamed.txt");
        assert_eq!(shares.get(&tok_unrelated).unwrap().path, "unrelated.txt");
        assert_eq!(shares.get(&tok_s2).unwrap().path, "f.txt");
    }
    let persisted = persisted_links(config_dir.path());
    let p_old = persisted.iter().find(|l| l.token == tok_old).unwrap();
    assert_eq!(p_old.path, "renamed.txt");
    assert_eq!(p_old.prefix, "renamed.txt");
    assert_eq!(p_old.name, "renamed.txt");

    // Directory rename moves exact and descendant links.
    std::fs::rename(root1.path().join("tree"), root1.path().join("moved")).unwrap();
    deliver(
        &running.app,
        "filesync.file_renamed",
        json!({"share_id": "s1", "from": "tree", "to": "moved"}),
    );
    {
        let shares = running.app.shares.read();
        let dir_link = shares.get(&tok_tree).unwrap();
        assert_eq!(dir_link.path, "moved");
        assert_eq!(dir_link.prefix, "moved");
        assert_eq!(dir_link.name, "moved");
        let sub_link = shares.get(&tok_tree_sub).unwrap();
        assert_eq!(sub_link.path, "moved/sub.txt");
        assert_eq!(sub_link.prefix, "moved/sub.txt");
        assert_eq!(sub_link.name, "sub.txt");
        assert_eq!(shares.get(&tok_unrelated).unwrap().path, "unrelated.txt");
        assert_eq!(shares.get(&tok_s2).unwrap().path, "f.txt");
    }
    let persisted = persisted_links(config_dir.path());
    let p_sub = persisted
        .iter()
        .find(|l| l.token == tok_tree_sub)
        .unwrap();
    assert_eq!(p_sub.path, "moved/sub.txt");
    assert_eq!(p_sub.name, "sub.txt");

    // Public access follows the moved paths.
    let resp = running
        .app
        .handle_http(&req(
            "GET",
            &format!("/api/filebrowser/s/{tok_old}"),
            "",
            None,
            None,
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(body_bytes(resp), b"renamed body");
    let resp = running
        .app
        .handle_http(&req(
            "GET",
            &format!("/api/filebrowser/s/{tok_tree_sub}"),
            "",
            None,
            None,
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(body_bytes(resp), b"sub");

    // Direct on_message handling also emits no bus events.
    let topics = drain_topics(&rx);
    assert!(
        topics
            .iter()
            .all(|t| !t.starts_with("filebrowser.") && t != "security.share.revoked"),
        "unexpected emitted events: {topics:?}"
    );
}

#[test]
fn notes_events_handle_paths_and_ignore_local_unknown_and_missing_fields() {
    let root1 = TempDir::new().unwrap();
    let root2 = TempDir::new().unwrap();
    write_file(&root1.path().join("f.txt"), b"f");
    write_file(&root1.path().join("notes/one.md"), b"one");
    write_file(&root1.path().join("notes/sub/two.md"), b"two");
    write_file(&root1.path().join("keep.txt"), b"keep");
    write_file(&root2.path().join("f.txt"), b"s2");
    let cfg = FrameworkConfig {
        shares: vec![
            share_def("s1", "One", root1.path(), "owner"),
            share_def("s2", "Two", root2.path(), "owner"),
        ],
        ..Default::default()
    };
    let config_dir = TempDir::new().unwrap();
    let running = start_in(config_dir.path(), &cfg, MessageBus::new());

    let tok_f = create_link(&running.app, "s1", "f.txt");
    let tok_dir = create_link(&running.app, "s1", "notes");
    let tok_one = create_link(&running.app, "s1", "notes/one.md");
    let tok_two = create_link(&running.app, "s1", "notes/sub/two.md");
    let tok_keep = create_link(&running.app, "s1", "keep.txt");
    let tok_s2 = create_link(&running.app, "s2", "f.txt");

    let all_tokens = || -> Vec<String> {
        let mut v: Vec<String> = running
            .app
            .shares
            .read()
            .keys()
            .cloned()
            .collect();
        v.sort();
        v
    };
    let expected_all = {
        let mut v = vec![
            tok_f.clone(),
            tok_dir.clone(),
            tok_one.clone(),
            tok_two.clone(),
            tok_keep.clone(),
            tok_s2.clone(),
        ];
        v.sort();
        v
    };
    assert_eq!(all_tokens(), expected_all);

    // Local mode and unknown/missing identifiers are ignored.
    deliver(
        &running.app,
        "notes.deleted",
        json!({"share_id": "local", "share_path": "keep.txt"}),
    );
    deliver(
        &running.app,
        "notes.deleted",
        json!({"share_id": "ghost", "share_path": "keep.txt"}),
    );
    deliver(
        &running.app,
        "notes.deleted",
        json!({"share_path": "keep.txt"}),
    );
    deliver(
        &running.app,
        "notes.deleted",
        json!({"share_id": "", "share_path": "keep.txt"}),
    );
    deliver(
        &running.app,
        "notes.deleted",
        json!({"share_id": "s1"}),
    );
    deliver(
        &running.app,
        "notes.deleted",
        json!({"share_id": "s1", "share_path": ""}),
    );
    deliver(
        &running.app,
        "notes.deleted",
        json!({"share_id": "s1", "share_path": "/"}),
    );
    deliver(
        &running.app,
        "notes.renamed",
        json!({"share_id": "local", "old_share_path": "notes", "share_path": "moved"}),
    );
    deliver(
        &running.app,
        "notes.renamed",
        json!({"share_id": "ghost", "old_share_path": "notes", "share_path": "moved"}),
    );
    deliver(
        &running.app,
        "notes.renamed",
        json!({"share_id": "s1", "old_share_path": "notes"}),
    );
    deliver(
        &running.app,
        "notes.renamed",
        json!({"share_id": "s1", "share_path": "moved"}),
    );
    deliver(
        &running.app,
        "notes.renamed",
        json!({"share_id": "s1", "old_share_path": "", "share_path": "moved"}),
    );
    deliver(
        &running.app,
        "filesync.file_deleted",
        json!({"share_id": "s1", "paths": []}),
    );
    deliver(
        &running.app,
        "filesync.file_deleted",
        json!({"share_id": "ghost", "paths": ["keep.txt"]}),
    );
    deliver(
        &running.app,
        "filesync.file_renamed",
        json!({"share_id": "s1", "from": "", "to": "x"}),
    );
    deliver(
        &running.app,
        "filesync.file_renamed",
        json!({"share_id": "s1", "from": "keep.txt"}),
    );
    assert_eq!(all_tokens(), expected_all);
    assert_eq!(persisted_tokens(config_dir.path()), expected_all);

    // notes.deleted removes the exact path link only.
    deliver(
        &running.app,
        "notes.deleted",
        json!({"share_id": "s1", "share_path": "/f.txt"}),
    );
    {
        let shares = running.app.shares.read();
        assert!(!shares.contains_key(&tok_f));
        for tok in [&tok_dir, &tok_one, &tok_two, &tok_keep, &tok_s2] {
            assert!(shares.contains_key(tok));
        }
    }
    assert!(!persisted_tokens(config_dir.path()).contains(&tok_f));

    // notes.renamed moves exact/descendant links from old_share_path to share_path.
    deliver(
        &running.app,
        "notes.renamed",
        json!({"share_id": "s1", "old_share_path": "/notes", "share_path": "archive"}),
    );
    {
        let shares = running.app.shares.read();
        let dir = shares.get(&tok_dir).unwrap();
        assert_eq!(dir.path, "archive");
        assert_eq!(dir.prefix, "archive");
        assert_eq!(dir.name, "archive");
        let one = shares.get(&tok_one).unwrap();
        assert_eq!(one.path, "archive/one.md");
        assert_eq!(one.prefix, "archive/one.md");
        assert_eq!(one.name, "one.md");
        let two = shares.get(&tok_two).unwrap();
        assert_eq!(two.path, "archive/sub/two.md");
        assert_eq!(two.prefix, "archive/sub/two.md");
        assert_eq!(two.name, "two.md");
        assert_eq!(shares.get(&tok_keep).unwrap().path, "keep.txt");
        assert_eq!(shares.get(&tok_s2).unwrap().path, "f.txt");
    }
    let persisted = persisted_links(config_dir.path());
    assert!(persisted
        .iter()
        .any(|l| l.token == tok_two && l.path == "archive/sub/two.md"));

    // notes.deleted on a descendant directory removes only that subtree.
    deliver(
        &running.app,
        "notes.deleted",
        json!({"share_id": "s1", "share_path": "archive/sub"}),
    );
    {
        let shares = running.app.shares.read();
        assert!(!shares.contains_key(&tok_two));
        assert!(shares.contains_key(&tok_dir));
        assert!(shares.contains_key(&tok_one));
        assert!(shares.contains_key(&tok_keep));
        assert!(shares.contains_key(&tok_s2));
    }
    assert!(!persisted_tokens(config_dir.path()).contains(&tok_two));
}
