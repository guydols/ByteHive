use bytehive_core::users::{AuthContext, AuthMethod, UserStore};
use bytehive_core::{
    App, AppRegistry, FrameworkConfig, GrantDef, HttpRequest, HttpResponse, MessageBus, ShareDef,
    ShareStore,
};
use bytehive_filebrowser::{now_ms, FileBrowserApp, PublicLink};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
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

fn start_with_shares(
    config_dir: &Path,
    cfg: &FrameworkConfig,
    bus: Arc<MessageBus>,
    users: Arc<UserStore>,
    shares: Arc<ShareStore>,
) -> Running {
    let config_path = config_dir.join("config.toml");
    let registry = AppRegistry::new(
        bus,
        Arc::new(cfg.clone()),
        users,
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

fn start_in(config_dir: &Path, cfg: &FrameworkConfig) -> Running {
    let shares = ShareStore::from_config(cfg, None);
    start_with_shares(
        config_dir,
        cfg,
        MessageBus::new(),
        UserStore::empty(),
        shares,
    )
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

fn admin() -> AuthContext {
    auth("admin", &["admin", "user"])
}

fn share_def(id: &str, name: &str, path: &Path, owner: &str) -> ShareDef {
    ShareDef {
        id: id.into(),
        name: name.into(),
        path: path.to_string_lossy().into_owned(),
        owner: owner.into(),
    }
}

fn grant(share_id: &str, principal: &str, role: &str, prefix: &str) -> GrantDef {
    GrantDef {
        share_id: share_id.into(),
        principal_type: "user".into(),
        principal: principal.into(),
        role: role.into(),
        prefix: prefix.into(),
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

fn create_link(app: &FileBrowserApp, auth: AuthContext, share: &str, prefix: &str) -> String {
    let resp = app
        .handle_http(&req(
            "POST",
            "/api/filebrowser/share",
            "",
            Some(json!({"share": share, "prefix": prefix})),
            Some(auth),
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

fn insert_link(
    app: &FileBrowserApp,
    token: &str,
    share_id: &str,
    path: &str,
    created_by: &str,
) {
    let name = path.rsplit('/').next().unwrap_or(path).to_string();
    app.shares.write().insert(
        token.into(),
        PublicLink {
            token: token.into(),
            share_id: share_id.into(),
            prefix: path.into(),
            path: path.into(),
            is_dir: false,
            name,
            password_protected: false,
            password_hash: None,
            expires_ms: None,
            created_by: created_by.into(),
            created_user_id: String::new(),
            created_ms: now_ms(),
            download_count: 0,
        },
    );
}

fn has_grant(shares: &ShareStore, share_id: &str, principal: &str, prefix: &str) -> bool {
    shares
        .grants_for_share(share_id)
        .iter()
        .any(|g| g.principal == principal && g.prefix == prefix)
}

#[test]
fn rename_moves_file_and_directory_links_and_keeps_unrelated_shares() {
    let root1 = TempDir::new().unwrap();
    let root2 = TempDir::new().unwrap();
    write_file(&root1.path().join("old.txt"), b"old file");
    write_file(&root1.path().join("dir/a.txt"), b"dir file");
    write_file(&root1.path().join("other.txt"), b"other");
    write_file(&root2.path().join("old.txt"), b"other share");
    write_file(&root2.path().join("dir/a.txt"), b"other share dir");
    let cfg = FrameworkConfig {
        shares: vec![
            share_def("s1", "One", root1.path(), "owner"),
            share_def("s2", "Two", root2.path(), "owner"),
        ],
        ..Default::default()
    };
    let config_dir = TempDir::new().unwrap();
    let running = start_in(config_dir.path(), &cfg);
    let owner = owner();

    let tok_file = create_link(&running.app, owner.clone(), "s1", "old.txt");
    let tok_dir = create_link(&running.app, owner.clone(), "s1", "dir");
    let tok_child = create_link(&running.app, owner.clone(), "s1", "dir/a.txt");
    let tok_other = create_link(&running.app, owner.clone(), "s1", "other.txt");
    let tok_s2_file = create_link(&running.app, owner.clone(), "s2", "old.txt");
    let tok_s2_dir = create_link(&running.app, owner.clone(), "s2", "dir/a.txt");

    // File rename.
    let resp = running
        .app
        .handle_http(&req(
            "POST",
            "/api/filebrowser/rename",
            "share=s1",
            Some(json!({"from": "old.txt", "to": "renamed.txt"})),
            Some(owner.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200, "{}", body_text(&resp));
    {
        let shares = running.app.shares.read();
        let link = shares.get(&tok_file).unwrap();
        assert_eq!(link.path, "renamed.txt");
        assert_eq!(link.prefix, "renamed.txt");
        assert_eq!(link.name, "renamed.txt");
        assert_eq!(link.token, tok_file);
        assert_eq!(shares.get(&tok_other).unwrap().path, "other.txt");
        assert_eq!(shares.get(&tok_s2_file).unwrap().path, "old.txt");
    }
    assert!(!root1.path().join("old.txt").exists());
    assert!(root1.path().join("renamed.txt").is_file());
    // Public access through the preserved token serves the new path.
    let access = running
        .app
        .handle_http(&req(
            "GET",
            &format!("/api/filebrowser/s/{tok_file}"),
            "",
            None,
            None,
        ))
        .unwrap();
    assert_eq!(access.status, 200);
    assert_eq!(body_bytes(access), b"old file");

    // Directory rename moves descendant links too.
    let resp = running
        .app
        .handle_http(&req(
            "POST",
            "/api/filebrowser/rename",
            "share=s1",
            Some(json!({"from": "dir", "to": "moved"})),
            Some(owner.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200, "{}", body_text(&resp));
    {
        let shares = running.app.shares.read();
        let dir_link = shares.get(&tok_dir).unwrap();
        assert_eq!(dir_link.path, "moved");
        assert_eq!(dir_link.prefix, "moved");
        assert_eq!(dir_link.name, "moved");
        let child_link = shares.get(&tok_child).unwrap();
        assert_eq!(child_link.path, "moved/a.txt");
        assert_eq!(child_link.prefix, "moved/a.txt");
        assert_eq!(child_link.name, "a.txt");
        assert_eq!(shares.get(&tok_other).unwrap().path, "other.txt");
        assert_eq!(shares.get(&tok_s2_dir).unwrap().path, "dir/a.txt");
        assert_eq!(shares.get(&tok_s2_dir).unwrap().prefix, "dir/a.txt");
    }
    assert!(!root1.path().join("dir").exists());
    assert!(root1.path().join("moved/a.txt").is_file());
    let access = running
        .app
        .handle_http(&req(
            "GET",
            &format!("/api/filebrowser/s/{tok_child}"),
            "",
            None,
            None,
        ))
        .unwrap();
    assert_eq!(access.status, 200);
    assert_eq!(body_bytes(access), b"dir file");
}

#[test]
fn rename_moves_grants_and_persists_config_store() {
    let root1 = TempDir::new().unwrap();
    let root2 = TempDir::new().unwrap();
    write_file(&root1.path().join("dir/sub/a.txt"), b"a");
    write_file(&root1.path().join("other.txt"), b"other");
    let cfg = FrameworkConfig {
        shares: vec![
            share_def("s1", "One", root1.path(), "owner"),
            share_def("s2", "Two", root2.path(), "owner"),
        ],
        grants: vec![
            grant("s1", "alice", "viewer", "dir"),
            grant("s1", "bob", "editor", "dir/sub"),
            grant("s1", "carol", "viewer", "dir2"),
            grant("s1", "dave", "viewer", ""),
            grant("s2", "alice", "viewer", "dir"),
        ],
        ..Default::default()
    };
    let config_dir = TempDir::new().unwrap();
    let cfg_path = config_dir.path().join("config.toml");
    let shares = ShareStore::from_config(&cfg, Some(cfg_path.clone()));
    let running = start_with_shares(
        config_dir.path(),
        &cfg,
        MessageBus::new(),
        UserStore::empty(),
        Arc::clone(&shares),
    );
    let owner = owner();
    let _tok = create_link(&running.app, owner.clone(), "s1", "dir");

    let resp = running
        .app
        .handle_http(&req(
            "POST",
            "/api/filebrowser/rename",
            "share=s1",
            Some(json!({"from": "dir", "to": "moved"})),
            Some(owner),
        ))
        .unwrap();
    assert_eq!(resp.status, 200, "{}", body_text(&resp));

    assert!(has_grant(&shares, "s1", "alice", "moved"));
    assert!(has_grant(&shares, "s1", "bob", "moved/sub"));
    assert!(has_grant(&shares, "s1", "carol", "dir2"));
    assert!(has_grant(&shares, "s1", "dave", ""));
    assert!(!has_grant(&shares, "s1", "alice", "dir"));
    assert!(!has_grant(&shares, "s1", "bob", "dir/sub"));
    assert!(has_grant(&shares, "s2", "alice", "dir"));

    // Persisted through the configured ConfigStore path.
    let raw = std::fs::read_to_string(&cfg_path).unwrap();
    let persisted = FrameworkConfig::from_toml(&raw).unwrap();
    let pg = |share: &str, principal: &str| -> Option<String> {
        persisted
            .grants
            .iter()
            .find(|g| g.share_id == share && g.principal == principal)
            .map(|g| g.prefix.clone())
    };
    assert_eq!(pg("s1", "alice").as_deref(), Some("moved"));
    assert_eq!(pg("s1", "bob").as_deref(), Some("moved/sub"));
    assert_eq!(pg("s1", "carol").as_deref(), Some("dir2"));
    assert_eq!(pg("s2", "alice").as_deref(), Some("dir"));
}

#[test]
fn rename_rolls_back_fs_when_link_persist_fails() {
    let root = TempDir::new().unwrap();
    write_file(&root.path().join("old.txt"), b"content");
    let cfg = FrameworkConfig {
        shares: vec![share_def("s1", "Docs", root.path(), "owner")],
        ..Default::default()
    };
    let config_dir = TempDir::new().unwrap();
    let running = start_in(config_dir.path(), &cfg);
    let owner = owner();
    let token = create_link(&running.app, owner.clone(), "s1", "old.txt");

    // Make the links persistence path unwritable (a directory).
    let links_path = config_dir.path().join("filebrowser_links.json");
    std::fs::remove_file(&links_path).unwrap();
    std::fs::create_dir(&links_path).unwrap();

    let resp = running
        .app
        .handle_http(&req(
            "POST",
            "/api/filebrowser/rename",
            "",
            Some(json!({"from": "old.txt", "to": "new.txt"})),
            Some(owner),
        ))
        .unwrap();
    assert_eq!(resp.status, 500, "body: {}", body_text(&resp));
    assert!(root.path().join("old.txt").is_file());
    assert_eq!(std::fs::read(root.path().join("old.txt")).unwrap(), b"content");
    assert!(!root.path().join("new.txt").exists());
    let link = running.app.shares.read().get(&token).cloned().unwrap();
    assert_eq!(link.path, "old.txt");
    assert_eq!(link.prefix, "old.txt");
    assert_eq!(link.name, "old.txt");
}

#[test]
fn rename_rolls_back_links_and_fs_when_grant_persist_fails() {
    let root = TempDir::new().unwrap();
    write_file(&root.path().join("old.txt"), b"content");
    let cfg = FrameworkConfig {
        shares: vec![share_def("s1", "Docs", root.path(), "owner")],
        grants: vec![
            grant("s1", "alice", "viewer", "old.txt"),
            grant("s1", "bob", "viewer", "new.txt"),
        ],
        ..Default::default()
    };
    let config_dir = TempDir::new().unwrap();
    let running = start_in(config_dir.path(), &cfg);
    let owner = owner();
    let token = create_link(&running.app, owner.clone(), "s1", "old.txt");

    // Point ShareStore persistence at an impossible config path (parent is a file).
    let blocker = config_dir.path().join("blocker");
    std::fs::write(&blocker, b"file").unwrap();
    let bad_store = ShareStore::from_config(&cfg, Some(blocker.join("config.toml")));
    let before_grants = bad_store.grants_for_share("s1");
    running.app.set_share_store(Arc::clone(&bad_store));

    let resp = running
        .app
        .handle_http(&req(
            "POST",
            "/api/filebrowser/rename",
            "",
            Some(json!({"from": "old.txt", "to": "new.txt"})),
            Some(owner),
        ))
        .unwrap();
    assert_eq!(resp.status, 500, "body: {}", body_text(&resp));
    assert!(root.path().join("old.txt").is_file());
    assert_eq!(std::fs::read(root.path().join("old.txt")).unwrap(), b"content");
    assert!(!root.path().join("new.txt").exists());
    let link = running.app.shares.read().get(&token).cloned().unwrap();
    assert_eq!(link.path, "old.txt");
    assert_eq!(link.prefix, "old.txt");
    assert_eq!(link.name, "old.txt");
    assert_eq!(bad_store.grants_for_share("s1"), before_grants);
    assert!(has_grant(&bad_store, "s1", "alice", "old.txt"));
    // Pre-existing destination grants stay untouched; no inverse prefix
    // rename may move `new.txt` grants onto `old.txt`.
    assert!(has_grant(&bad_store, "s1", "bob", "new.txt"));
    assert!(!has_grant(&bad_store, "s1", "bob", "old.txt"));
    assert!(!has_grant(&bad_store, "s1", "alice", "new.txt"));
}

#[test]
fn delete_revokes_links_and_grants_for_file_and_directory_and_restore_keeps_revoked() {
    let root = TempDir::new().unwrap();
    write_file(&root.path().join("f.txt"), b"f");
    write_file(&root.path().join("dir/a.txt"), b"a");
    write_file(&root.path().join("dir/sub/b.txt"), b"b");
    write_file(&root.path().join("other.txt"), b"other");
    let root2 = TempDir::new().unwrap();
    write_file(&root2.path().join("f.txt"), b"s2");
    let cfg = FrameworkConfig {
        shares: vec![
            share_def("s1", "One", root.path(), "owner"),
            share_def("s2", "Two", root2.path(), "owner"),
        ],
        grants: vec![
            grant("s1", "alice", "viewer", "f.txt"),
            grant("s1", "bob", "viewer", "dir/sub"),
            grant("s1", "carol", "viewer", "dir"),
            grant("s1", "dave", "viewer", ""),
            grant("s1", "eve", "viewer", "dir2"),
            grant("s1", "frank", "viewer", "other.txt"),
            grant("s2", "alice", "viewer", "f.txt"),
        ],
        ..Default::default()
    };
    let config_dir = TempDir::new().unwrap();
    let running = start_in(config_dir.path(), &cfg);
    let owner = owner();
    let tok_f = create_link(&running.app, owner.clone(), "s1", "f.txt");
    let tok_dir = create_link(&running.app, owner.clone(), "s1", "dir");
    let tok_dira = create_link(&running.app, owner.clone(), "s1", "dir/a.txt");
    let tok_sub = create_link(&running.app, owner.clone(), "s1", "dir/sub/b.txt");
    let tok_other = create_link(&running.app, owner.clone(), "s1", "other.txt");
    let tok_s2 = create_link(&running.app, owner.clone(), "s2", "f.txt");

    // Delete one file: removes its link and exact grant.
    let resp = running
        .app
        .handle_http(&req(
            "DELETE",
            "/api/filebrowser/delete",
            "share=s1&path=f.txt",
            None,
            Some(owner.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200, "{}", body_text(&resp));
    {
        let shares = running.app.shares.read();
        assert!(!shares.contains_key(&tok_f));
        for tok in [&tok_dir, &tok_dira, &tok_sub, &tok_other, &tok_s2] {
            assert!(shares.contains_key(tok), "unexpectedly removed {tok}");
        }
    }
    {
        let store = running.app.share_store();
        assert!(!has_grant(&store, "s1", "alice", "f.txt"));
        assert!(has_grant(&store, "s1", "bob", "dir/sub"));
        assert!(has_grant(&store, "s1", "carol", "dir"));
        assert!(has_grant(&store, "s1", "dave", ""));
        assert!(has_grant(&store, "s1", "eve", "dir2"));
        assert!(has_grant(&store, "s1", "frank", "other.txt"));
        assert!(has_grant(&store, "s2", "alice", "f.txt"));
    }

    // Delete a directory: removes descendant links and descendant/exact grants.
    let resp = running
        .app
        .handle_http(&req(
            "DELETE",
            "/api/filebrowser/delete",
            "share=s1&path=dir",
            None,
            Some(owner.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200, "{}", body_text(&resp));
    {
        let shares = running.app.shares.read();
        for tok in [&tok_dir, &tok_dira, &tok_sub] {
            assert!(!shares.contains_key(tok), "link {tok} not revoked");
        }
        assert!(shares.contains_key(&tok_other));
        assert!(shares.contains_key(&tok_s2));
    }
    {
        let store = running.app.share_store();
        assert!(!has_grant(&store, "s1", "bob", "dir/sub"));
        assert!(!has_grant(&store, "s1", "carol", "dir"));
        assert!(has_grant(&store, "s1", "dave", ""));
        assert!(has_grant(&store, "s1", "eve", "dir2"));
        assert!(has_grant(&store, "s1", "frank", "other.txt"));
        assert!(has_grant(&store, "s2", "alice", "f.txt"));
    }

    // Restoring the directory does not revive links or grants.
    let list = running
        .app
        .handle_http(&req(
            "GET",
            "/api/filebrowser/trash",
            "share=s1",
            None,
            Some(owner.clone()),
        ))
        .unwrap();
    assert_eq!(list.status, 200);
    let entries = body_json(&list)["entries"].as_array().unwrap().clone();
    let entry = entries
        .iter()
        .find(|e| e["original_path"] == "dir")
        .expect("trash entry for dir");
    let id = entry["id"].as_str().unwrap().to_string();
    let resp = running
        .app
        .handle_http(&req(
            "POST",
            &format!("/api/filebrowser/trash/{id}/restore"),
            "share=s1",
            Some(json!({})),
            Some(owner),
        ))
        .unwrap();
    assert_eq!(resp.status, 200, "{}", body_text(&resp));
    assert!(root.path().join("dir").is_dir());
    assert!(root.path().join("dir/a.txt").is_file());
    {
        let shares = running.app.shares.read();
        assert!(!shares.contains_key(&tok_dir));
        assert!(!shares.contains_key(&tok_dira));
        assert!(!shares.contains_key(&tok_sub));
    }
    {
        let store = running.app.share_store();
        assert!(!has_grant(&store, "s1", "bob", "dir/sub"));
        assert!(!has_grant(&store, "s1", "carol", "dir"));
    }
}

#[test]
fn batch_delete_revokes_only_successful_paths_links_and_grants() {
    let root = TempDir::new().unwrap();
    write_file(&root.path().join("b1.txt"), b"1");
    write_file(&root.path().join("b2.txt"), b"2");
    write_file(&root.path().join("keep.txt"), b"keep");
    let root2 = TempDir::new().unwrap();
    write_file(&root2.path().join("b1.txt"), b"s2");
    let cfg = FrameworkConfig {
        shares: vec![
            share_def("s2", "Two", root2.path(), "owner"),
            share_def("s1", "One", root.path(), "owner"),
        ],
        grants: vec![
            grant("s1", "alice", "viewer", "b1.txt"),
            grant("s1", "bob", "viewer", "b2.txt"),
            grant("s1", "carol", "viewer", "missing.txt"),
            grant("s1", "dave", "viewer", "keep.txt"),
            grant("s1", "eve", "viewer", ""),
            grant("s2", "alice", "viewer", "b1.txt"),
        ],
        ..Default::default()
    };
    let config_dir = TempDir::new().unwrap();
    let running = start_in(config_dir.path(), &cfg);
    let owner = owner();
    let tok_b1 = create_link(&running.app, owner.clone(), "s1", "b1.txt");
    let tok_b2 = create_link(&running.app, owner.clone(), "s1", "b2.txt");
    let tok_keep = create_link(&running.app, owner.clone(), "s1", "keep.txt");
    let tok_s2 = create_link(&running.app, owner.clone(), "s2", "b1.txt");
    insert_link(&running.app, "tok_missing", "s1", "missing.txt", "owner");

    let resp = running
        .app
        .handle_http(&req(
            "POST",
            "/api/filebrowser/batch-delete",
            "share=s1",
            Some(json!({"paths": ["b1.txt", "missing.txt", "b2.txt"]})),
            Some(owner),
        ))
        .unwrap();
    assert_eq!(resp.status, 200, "{}", body_text(&resp));
    let j = body_json(&resp);
    assert_eq!(j["ok"], true);
    assert_eq!(j["deleted"], 2);
    assert_eq!(j["requested"], 3);
    assert_eq!(j["failed"].as_array().unwrap().len(), 1);

    {
        let shares = running.app.shares.read();
        assert!(!shares.contains_key(&tok_b1));
        assert!(!shares.contains_key(&tok_b2));
        // Failed path keeps its link; unrelated and other-share links remain.
        assert!(shares.contains_key("tok_missing"));
        assert!(shares.contains_key(&tok_keep));
        assert!(shares.contains_key(&tok_s2));
    }
    {
        let store = running.app.share_store();
        assert!(!has_grant(&store, "s1", "alice", "b1.txt"));
        assert!(!has_grant(&store, "s1", "bob", "b2.txt"));
        assert!(has_grant(&store, "s1", "carol", "missing.txt"));
        assert!(has_grant(&store, "s1", "dave", "keep.txt"));
        assert!(has_grant(&store, "s1", "eve", ""));
        assert!(has_grant(&store, "s2", "alice", "b1.txt"));
    }
}

#[test]
fn delete_persist_failure_still_revokes_links_in_memory() {
    let root = TempDir::new().unwrap();
    write_file(&root.path().join("f.txt"), b"data");
    let cfg = FrameworkConfig {
        shares: vec![share_def("s1", "Docs", root.path(), "owner")],
        ..Default::default()
    };
    let config_dir = TempDir::new().unwrap();
    let running = start_in(config_dir.path(), &cfg);
    let owner = owner();
    let token = create_link(&running.app, owner.clone(), "s1", "f.txt");

    let links_path = config_dir.path().join("filebrowser_links.json");
    std::fs::remove_file(&links_path).unwrap();
    std::fs::create_dir(&links_path).unwrap();

    let resp = running
        .app
        .handle_http(&req(
            "DELETE",
            "/api/filebrowser/delete",
            "share=s1&path=f.txt",
            None,
            Some(owner),
        ))
        .unwrap();
    // File is already trashed and links are revoked in memory (fail-closed),
    // but the persistence failure must be reported rather than a 200.
    assert_eq!(resp.status, 500, "{}", body_text(&resp));
    assert!(body_text(&resp).contains("trash"), "{}", body_text(&resp));
    assert!(!root.path().join("f.txt").exists());
    assert!(!running.app.shares.read().contains_key(&token));
}

#[test]
fn delete_space_prunes_links_for_deleted_share_only() {
    let root1 = TempDir::new().unwrap();
    let root2 = TempDir::new().unwrap();
    write_file(&root1.path().join("f.txt"), b"one");
    write_file(&root2.path().join("f.txt"), b"two");
    let cfg = FrameworkConfig {
        shares: vec![
            share_def("s1", "One", root1.path(), "owner"),
            share_def("s2", "Two", root2.path(), "owner"),
        ],
        ..Default::default()
    };
    let config_dir = TempDir::new().unwrap();
    let running = start_in(config_dir.path(), &cfg);
    let owner = owner();
    let tok_s1 = create_link(&running.app, owner.clone(), "s1", "f.txt");
    let tok_s2 = create_link(&running.app, owner.clone(), "s2", "f.txt");

    let resp = running
        .app
        .handle_http(&req(
            "DELETE",
            "/api/filebrowser/spaces/s1",
            "",
            None,
            Some(admin()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200, "{}", body_text(&resp));
    {
        let shares = running.app.shares.read();
        assert!(!shares.contains_key(&tok_s1));
        assert!(shares.contains_key(&tok_s2));
    }
    let raw = std::fs::read_to_string(config_dir.path().join("filebrowser_links.json")).unwrap();
    assert!(!raw.contains(&tok_s1));
    assert!(raw.contains(&tok_s2));
}

#[test]
fn batch_delete_persist_failure_returns_500_and_revokes_in_memory() {
    let root = TempDir::new().unwrap();
    write_file(&root.path().join("a.txt"), b"a");
    write_file(&root.path().join("b.txt"), b"b");
    let cfg = FrameworkConfig {
        shares: vec![share_def("s1", "Docs", root.path(), "owner")],
        ..Default::default()
    };
    let config_dir = TempDir::new().unwrap();
    let running = start_in(config_dir.path(), &cfg);
    let owner = owner();
    let tok_a = create_link(&running.app, owner.clone(), "s1", "a.txt");
    let tok_b = create_link(&running.app, owner.clone(), "s1", "b.txt");

    let links_path = config_dir.path().join("filebrowser_links.json");
    std::fs::remove_file(&links_path).unwrap();
    std::fs::create_dir(&links_path).unwrap();

    let resp = running
        .app
        .handle_http(&req(
            "POST",
            "/api/filebrowser/batch-delete",
            "share=s1",
            Some(json!({"paths": ["a.txt", "b.txt"]})),
            Some(owner),
        ))
        .unwrap();
    assert_eq!(resp.status, 500, "{}", body_text(&resp));
    assert!(body_text(&resp).contains("trash"), "{}", body_text(&resp));
    assert!(!root.path().join("a.txt").exists());
    assert!(!root.path().join("b.txt").exists());
    let shares = running.app.shares.read();
    assert!(!shares.contains_key(&tok_a));
    assert!(!shares.contains_key(&tok_b));
}

#[test]
fn delete_grant_persist_failure_returns_500_after_trash_move() {
    let root = TempDir::new().unwrap();
    write_file(&root.path().join("f.txt"), b"data");
    let cfg = FrameworkConfig {
        shares: vec![share_def("s1", "Docs", root.path(), "owner")],
        grants: vec![grant("s1", "alice", "viewer", "f.txt")],
        ..Default::default()
    };
    let config_dir = TempDir::new().unwrap();
    let running = start_in(config_dir.path(), &cfg);
    let owner = owner();
    let token = create_link(&running.app, owner.clone(), "s1", "f.txt");

    let blocker = config_dir.path().join("blocker");
    std::fs::write(&blocker, b"file").unwrap();
    let bad_store = ShareStore::from_config(&cfg, Some(blocker.join("config.toml")));
    running.app.set_share_store(Arc::clone(&bad_store));

    let resp = running
        .app
        .handle_http(&req(
            "DELETE",
            "/api/filebrowser/delete",
            "share=s1&path=f.txt",
            None,
            Some(owner.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 500, "{}", body_text(&resp));
    // File remains trashed; link revoked in memory; grant persistence failed.
    assert!(!root.path().join("f.txt").exists());
    assert!(!running.app.shares.read().contains_key(&token));
    assert!(has_grant(&bad_store, "s1", "alice", "f.txt"));
    let list = running
        .app
        .handle_http(&req(
            "GET",
            "/api/filebrowser/trash",
            "share=s1",
            None,
            Some(owner.clone()),
        ))
        .unwrap();
    assert_eq!(list.status, 200);
    assert!(body_json(&list)["entries"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["original_path"] == "f.txt"));
}

#[test]
fn delete_space_prune_persist_failure_returns_500_after_prune() {
    let root = TempDir::new().unwrap();
    write_file(&root.path().join("f.txt"), b"one");
    let cfg = FrameworkConfig {
        shares: vec![share_def("s1", "One", root.path(), "owner")],
        ..Default::default()
    };
    let config_dir = TempDir::new().unwrap();
    let running = start_in(config_dir.path(), &cfg);
    let token = create_link(&running.app, owner(), "s1", "f.txt");
    let links_path = config_dir.path().join("filebrowser_links.json");
    std::fs::remove_file(&links_path).unwrap();
    std::fs::create_dir(&links_path).unwrap();

    let resp = running
        .app
        .handle_http(&req(
            "DELETE",
            "/api/filebrowser/spaces/s1",
            "",
            None,
            Some(admin()),
        ))
        .unwrap();
    assert_eq!(resp.status, 500, "{}", body_text(&resp));
    assert!(!running.app.shares.read().contains_key(&token));
    assert!(running.app.share_store.read().get_share("s1").is_none());
}

#[test]
fn legacy_link_prefix_path_migrated_on_load() {
    let root = TempDir::new().unwrap();
    write_file(&root.path().join("f.txt"), b"legacy body");
    let cfg = FrameworkConfig {
        shares: vec![share_def("s1", "Docs", root.path(), "owner")],
        ..Default::default()
    };
    let config_dir = TempDir::new().unwrap();
    let legacy = serde_json::json!({
        "token": "legacytok",
        "share_id": "s1",
        "prefix": "some/parent",
        "path": "f.txt",
        "is_dir": false,
        "name": "f.txt",
        "password_protected": false,
        "password_hash": null,
        "expires_ms": null,
        "created_by": "owner",
        "created_user_id": "",
        "created_ms": now_ms(),
        "download_count": 0
    });
    std::fs::write(
        config_dir.path().join("filebrowser_links.json"),
        serde_json::to_vec_pretty(&vec![legacy]).unwrap(),
    )
    .unwrap();

    let running = start_in(config_dir.path(), &cfg);
    {
        let shares = running.app.shares.read();
        let link = shares.get("legacytok").expect("legacy link loaded");
        assert_eq!(link.path, "f.txt");
        assert_eq!(link.prefix, "f.txt");
    }
    let persisted: Vec<PublicLink> = serde_json::from_slice(
        &std::fs::read(config_dir.path().join("filebrowser_links.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(persisted[0].prefix, "f.txt");
    assert_eq!(persisted[0].path, "f.txt");

    // The owner can still access the canonicalized link target.
    let resp = running
        .app
        .handle_http(&req(
            "GET",
            "/api/filebrowser/s/legacytok",
            "",
            None,
            None,
        ))
        .unwrap();
    assert_eq!(resp.status, 200, "{}", body_text(&resp));
    assert_eq!(body_bytes(resp), b"legacy body");
}
