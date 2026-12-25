use bytehive_core::users::{AuthContext, AuthMethod, Group, UserEntry, UserStore};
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

fn auth(username: &str, groups: &[&str]) -> AuthContext {
    AuthContext {
        username: username.into(),
        display_name: username.into(),
        groups: groups.iter().map(|g| g.to_string()).collect(),
        method: AuthMethod::Session,
    }
}

fn admin() -> AuthContext {
    auth("admin", &["admin", "user"])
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

fn grant(share_id: &str, principal: &str, role: &str, prefix: &str) -> GrantDef {
    GrantDef {
        share_id: share_id.into(),
        principal_type: "user".into(),
        principal: principal.into(),
        role: role.into(),
        prefix: prefix.into(),
    }
}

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

fn start_in(
    config_dir: &Path,
    cfg: &FrameworkConfig,
    bus: Arc<MessageBus>,
    users: Arc<UserStore>,
) -> Running {
    let shares = ShareStore::from_config(cfg, None);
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

fn req_raw(
    method: &str,
    path: &str,
    query: &str,
    body: Vec<u8>,
    auth: Option<AuthContext>,
) -> HttpRequest {
    HttpRequest {
        method: method.into(),
        path: path.into(),
        query: query.into(),
        headers: HashMap::new(),
        body,
        auth,
    }
}

fn req(
    method: &str,
    path: &str,
    query: &str,
    body: Option<Value>,
    auth: Option<AuthContext>,
) -> HttpRequest {
    req_raw(
        method,
        path,
        query,
        body.map(|v| serde_json::to_vec(&v).unwrap()).unwrap_or_default(),
        auth,
    )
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

fn drain(bus_rx: &bytehive_core::bus::BusReceiver) -> Vec<(String, Value)> {
    let mut out = Vec::new();
    while let Ok(msg) = bus_rx.try_recv() {
        out.push((msg.topic.clone(), msg.payload.clone()));
    }
    out
}

fn link(token: &str, share_id: &str, path: &str, expires_ms: Option<u64>) -> PublicLink {
    PublicLink {
        token: token.into(),
        share_id: share_id.into(),
        prefix: path.into(),
        path: path.into(),
        is_dir: false,
        name: path.into(),
        password_protected: false,
        password_hash: None,
        expires_ms,
        created_by: "owner".into(),
        created_user_id: String::new(),
        created_ms: now_ms(),
        download_count: 0,
    }
}

#[test]
fn public_links_persist_across_restart_and_hash_is_never_in_api() {
    let config_dir = TempDir::new().unwrap();
    let share_dir = TempDir::new().unwrap();
    std::fs::write(share_dir.path().join("secret.txt"), b"secret body").unwrap();
    let cfg = FrameworkConfig {
        shares: vec![share_def("s1", "Docs", share_dir.path(), "owner")],
        ..Default::default()
    };

    let token;
    let hash;
    {
        let bus = MessageBus::new();
        let running = start_in(
            config_dir.path(),
            &cfg,
            bus,
            UserStore::empty(),
        );
        let resp = running
            .app
            .handle_http(&req(
                "POST",
                "/api/filebrowser/share",
                "",
                Some(json!({
                    "share": "s1",
                    "prefix": "secret.txt",
                    "password": "pw123"
                })),
                Some(owner()),
            ))
            .unwrap();
        assert_eq!(resp.status, 200, "body: {}", body_text(&resp));
        let text = body_text(&resp);
        assert!(!text.contains("password_hash"));
        assert!(!text.contains("$argon2"));
        let j = body_json(&resp);
        token = j["token"].as_str().unwrap().to_string();
        hash = running
            .app
            .shares
            .read()
            .get(&token)
            .unwrap()
            .password_hash
            .clone()
            .unwrap();
        let persisted = config_dir.path().join("filebrowser_links.json");
        let raw = std::fs::read_to_string(&persisted).unwrap();
        assert!(raw.contains("password_hash"));
        assert!(raw.contains(&hash));
        assert!(raw.contains(&token));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&persisted).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "links file must be 0600");
        }
    }

    // New app instance with the same config dir re-loads the link.
    {
        let bus = MessageBus::new();
        let running = start_in(config_dir.path(), &cfg, bus, UserStore::empty());
        let resp = running
            .app
            .handle_http(&req(
                "GET",
                "/api/filebrowser/shares",
                "",
                None,
                Some(owner()),
            ))
            .unwrap();
        assert_eq!(resp.status, 200);
        let text = body_text(&resp);
        assert!(!text.contains("password_hash"), "leaked hash: {text}");
        assert!(!text.contains(&hash), "leaked hash value: {text}");
        let j = body_json(&resp);
        let shares = j["shares"].as_array().unwrap();
        assert_eq!(shares.len(), 1);
        assert_eq!(shares[0]["token"], token);
        assert_eq!(shares[0]["share_id"], "s1");
        assert_eq!(shares[0]["prefix"], "secret.txt");
        assert_eq!(shares[0]["password_protected"], true);
        assert!(shares[0].get("password_hash").is_none());

        // Password form without auth, then verification after reload.
        let form = running
            .app
            .handle_http(&req(
                "GET",
                &format!("/api/filebrowser/s/{token}"),
                "",
                None,
                None,
            ))
            .unwrap();
        assert!(form.content_type.contains("text/html"));
        assert!(body_text(&form).contains("Password Required"));

        let ok = running
            .app
            .handle_http(&req(
                "POST",
                &format!("/api/filebrowser/s/{token}"),
                "",
                Some(json!({"password": "pw123"})),
                None,
            ))
            .unwrap();
        assert_eq!(ok.status, 200);
        assert_eq!(body_bytes(ok), b"secret body");
    }
}

#[test]
fn expired_and_corrupt_link_store_is_pruned_and_handled() {
    let config_dir = TempDir::new().unwrap();
    let share_dir = TempDir::new().unwrap();
    std::fs::write(share_dir.path().join("f.txt"), b"content").unwrap();
    let cfg = FrameworkConfig {
        shares: vec![share_def("s1", "Docs", share_dir.path(), "owner")],
        ..Default::default()
    };
    let persisted = config_dir.path().join("filebrowser_links.json");

    let links = vec![
        link("validtok", "s1", "f.txt", None),
        link("expiredtok", "s1", "f.txt", Some(1)),
        link("legacytok", "", "f.txt", None),
    ];
    std::fs::write(&persisted, serde_json::to_vec_pretty(&links).unwrap()).unwrap();

    let bus = MessageBus::new();
    let running = start_in(config_dir.path(), &cfg, bus, UserStore::empty());
    let resp = running
        .app
        .handle_http(&req(
            "GET",
            "/api/filebrowser/shares",
            "",
            None,
            Some(owner()),
        ))
        .unwrap();
    let tokens: Vec<String> = body_json(&resp)["shares"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["token"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(tokens, vec!["validtok".to_string()]);
    let on_disk: Vec<PublicLink> =
        serde_json::from_slice(&std::fs::read(&persisted).unwrap()).unwrap();
    assert_eq!(on_disk.len(), 1);
    assert_eq!(on_disk[0].token, "validtok");
    drop(running);

    // Corrupt file: start succeeds with no links without crashing.
    std::fs::write(&persisted, b"{not valid json").unwrap();
    let bus = MessageBus::new();
    let running = start_in(config_dir.path(), &cfg, bus, UserStore::empty());
    let resp = running
        .app
        .handle_http(&req(
            "GET",
            "/api/filebrowser/shares",
            "",
            None,
            Some(owner()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(body_json(&resp)["shares"].as_array().unwrap().len(), 0);
    let resp = running
        .app
        .handle_http(&req(
            "GET",
            "/api/filebrowser/s/validtok",
            "",
            None,
            None,
        ))
        .unwrap();
    assert!(resp.content_type.contains("text/html"));
}

#[test]
fn persist_failure_rolls_back_in_memory_link() {
    let config_dir = TempDir::new().unwrap();
    let share_dir = TempDir::new().unwrap();
    std::fs::write(share_dir.path().join("f.txt"), b"content").unwrap();
    let cfg = FrameworkConfig {
        shares: vec![share_def("s1", "Docs", share_dir.path(), "owner")],
        ..Default::default()
    };
    // Make the links path a directory so atomic rename fails.
    std::fs::create_dir(config_dir.path().join("filebrowser_links.json")).unwrap();
    let bus = MessageBus::new();
    let running = start_in(config_dir.path(), &cfg, bus, UserStore::empty());
    let resp = running
        .app
        .handle_http(&req(
            "POST",
            "/api/filebrowser/share",
            "",
            Some(json!({"share": "s1", "prefix": "f.txt"})),
            Some(owner()),
        ))
        .unwrap();
    assert_eq!(resp.status, 500);
    assert!(running.app.shares.read().is_empty());
    let listed = running
        .app
        .handle_http(&req(
            "GET",
            "/api/filebrowser/shares",
            "",
            None,
            Some(owner()),
        ))
        .unwrap();
    assert_eq!(body_json(&listed)["shares"].as_array().unwrap().len(), 0);
}

#[test]
fn principals_endpoint_admin_owner_and_forbidden() {
    let config_dir = TempDir::new().unwrap();
    let share_dir = TempDir::new().unwrap();
    let cfg = FrameworkConfig {
        shares: vec![share_def("s1", "Docs", share_dir.path(), "alice")],
        ..Default::default()
    };
    let users = UserStore::new(
        vec![
            UserEntry {
                username: "alice".into(),
                password_hash: String::new(),
                display_name: "Alice A".into(),
                id: String::new(),
            },
            UserEntry {
                username: "bob".into(),
                password_hash: String::new(),
                display_name: "Bob B".into(),
                id: String::new(),
            },
        ],
        vec![Group {
            name: "team".into(),
            description: "Team members".into(),
            members: vec!["alice".into()],
        }],
        vec![],
        Some(config_dir.path().join("config.toml")),
        String::new(),
    );
    let bus = MessageBus::new();
    let running = start_in(config_dir.path(), &cfg, bus, users);

    // Anonymous -> 401.
    let resp = running
        .app
        .handle_http(&req(
            "GET",
            "/api/filebrowser/principals",
            "",
            None,
            None,
        ))
        .unwrap();
    assert_eq!(resp.status, 401);

    // Admin allowed.
    let resp = running
        .app
        .handle_http(&req(
            "GET",
            "/api/filebrowser/principals",
            "",
            None,
            Some(admin()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
    let j = body_json(&resp);
    let users_json = j["users"].as_array().unwrap();
    assert!(users_json
        .iter()
        .any(|u| u["username"] == "alice" && u["display_name"] == "Alice A"));
    assert!(users_json
        .iter()
        .any(|u| u["username"] == "bob" && u["display_name"] == "Bob B"));
    let groups_json = j["groups"].as_array().unwrap();
    assert!(groups_json
        .iter()
        .any(|g| g["name"] == "team" && g["description"] == "Team members"));

    // Non-admin share owner allowed.
    let resp = running
        .app
        .handle_http(&req(
            "GET",
            "/api/filebrowser/principals",
            "",
            None,
            Some(auth("alice", &["user"])),
        ))
        .unwrap();
    assert_eq!(resp.status, 200);

    // Non-owner non-admin forbidden.
    let resp = running
        .app
        .handle_http(&req(
            "GET",
            "/api/filebrowser/principals",
            "",
            None,
            Some(auth("bob", &["user"])),
        ))
        .unwrap();
    assert_eq!(resp.status, 403);
}

#[test]
fn no_shares_returns_conflict_for_share_scoped_endpoints() {
    let config_dir = TempDir::new().unwrap();
    let cfg = FrameworkConfig::default();
    let bus = MessageBus::new();
    let running = start_in(config_dir.path(), &cfg, bus, UserStore::empty());

    let status = running.app.handle_status();
    assert_eq!(status.status, 200);
    assert_eq!(body_json(&status)["root"], "");

    let spaces = running
        .app
        .handle_http(&req(
            "GET",
            "/api/filebrowser/spaces-defs",
            "",
            None,
            Some(admin()),
        ))
        .unwrap();
    assert_eq!(spaces.status, 200);
    assert_eq!(body_json(&spaces)["shares"].as_array().unwrap().len(), 0);

    let endpoints: Vec<(&str, &str, &str, Option<Value>)> = vec![
        ("GET", "/api/filebrowser/ls", "", None),
        ("GET", "/api/filebrowser/download", "path=x", None),
        ("POST", "/api/filebrowser/download-zip", "", Some(json!({"paths": ["x"]}))),
        ("POST", "/api/filebrowser/upload", "name=x", None),
        ("POST", "/api/filebrowser/mkdir", "", Some(json!({"path": "d"}))),
        ("DELETE", "/api/filebrowser/delete", "path=x", None),
        ("POST", "/api/filebrowser/batch-delete", "", Some(json!({"paths": ["x"]}))),
        ("POST", "/api/filebrowser/rename", "", Some(json!({"from": "a", "to": "b"}))),
        ("POST", "/api/filebrowser/share", "", Some(json!({"share": "s1", "prefix": "a"}))),
        ("POST", "/api/filebrowser/batch-share", "", Some(json!({"share": "s1", "paths": ["a"]}))),
        ("GET", "/api/filebrowser/preview", "path=x", None),
        ("GET", "/api/filebrowser/read", "path=x", None),
        ("POST", "/api/filebrowser/write", "", Some(json!({"path": "x", "content": "y"}))),
        ("POST", "/api/filebrowser/copy", "", Some(json!({"from": "a", "to": "b"}))),
        ("POST", "/api/filebrowser/batch-copy", "", Some(json!({"copies": [{"from": "a", "to": "b"}]}))),
        ("GET", "/api/filebrowser/search", "q=x", None),
        ("GET", "/api/filebrowser/thumb", "path=x", None),
        ("GET", "/api/filebrowser/detect", "path=x", None),
        ("GET", "/api/filebrowser/trash", "", None),
        ("DELETE", "/api/filebrowser/trash", "", None),
        ("POST", "/api/filebrowser/trash/purge-expired", "", None),
        ("POST", "/api/filebrowser/trash/x/restore", "", Some(json!({}))),
        ("DELETE", "/api/filebrowser/trash/x", "", None),
    ];
    for (method, path, query, body) in endpoints {
        let resp = running
            .app
            .handle_http(&req(method, path, query, body, Some(admin())))
            .unwrap();
        assert_eq!(resp.status, 409, "{method} {path}");
        assert_eq!(
            body_json(&resp)["error"],
            "no shares configured",
            "{method} {path}"
        );
    }
}

#[test]
fn audit_events_and_share_link_topics_have_no_secrets() {
    let config_dir = TempDir::new().unwrap();
    let share_dir = TempDir::new().unwrap();
    std::fs::write(share_dir.path().join("a.txt"), b"content").unwrap();
    let cfg = FrameworkConfig {
        shares: vec![share_def("s1", "Docs", share_dir.path(), "owner")],
        grants: vec![grant("s1", "owner", "editor", "")],
        ..Default::default()
    };
    let bus = MessageBus::new();
    let rx = bus.sub("*");
    let running = start_in(
        config_dir.path(),
        &cfg,
        Arc::clone(&bus),
        UserStore::empty(),
    );

    // Create public link with password.
    let resp = running
        .app
        .handle_http(&req(
            "POST",
            "/api/filebrowser/share",
            "",
            Some(json!({"share": "s1", "prefix": "a.txt", "password": "pw-secret"})),
            Some(owner()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
    let token = body_json(&resp)["token"].as_str().unwrap().to_string();
    let msgs = drain(&rx);
    let created = msgs
        .iter()
        .find(|(t, _)| t == "security.share.created")
        .expect("security.share.created published");
    assert_eq!(created.1["actor"], "owner");
    assert_eq!(created.1["share_id"], "s1");
    assert_eq!(created.1["prefix"], "a.txt");
    assert_eq!(created.1["path"], "a.txt");
    assert_eq!(created.1["name"], "a.txt");
    assert_eq!(created.1["is_dir"], false);
    assert_eq!(created.1["password_protected"], true);
    assert!(created.1.get("expires_ms").is_some());
    let serialized = serde_json::to_string(&created.1).unwrap();
    assert!(!serialized.contains(&token));
    assert!(!serialized.contains("pw-secret"));
    assert!(!serialized.contains("password_hash"));

    // File operations.
    let resp = running
        .app
        .handle_http(&req_raw(
            "POST",
            "/api/filebrowser/upload",
            "name=up.txt",
            b"data".to_vec(),
            Some(owner()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200, "body: {}", body_text(&resp));
    let resp = running
        .app
        .handle_http(&req(
            "GET",
            "/api/filebrowser/download",
            "path=up.txt",
            None,
            Some(owner()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
    let resp = running
        .app
        .handle_http(&req(
            "POST",
            "/api/filebrowser/mkdir",
            "",
            Some(json!({"path": "d"})),
            Some(owner()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
    let resp = running
        .app
        .handle_http(&req(
            "POST",
            "/api/filebrowser/rename",
            "",
            Some(json!({"from": "d", "to": "d2"})),
            Some(owner()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
    let resp = running
        .app
        .handle_http(&req(
            "DELETE",
            "/api/filebrowser/delete",
            "path=up.txt",
            None,
            Some(owner()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200);

    // Grants keep their existing event contract.
    let resp = running
        .app
        .handle_http(&req(
            "POST",
            "/api/filebrowser/space-grants",
            "",
            Some(json!({
                "share_id": "s1",
                "principal_type": "user",
                "principal": "bob",
                "role": "viewer",
                "prefix": ""
            })),
            Some(owner()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
    let resp = running
        .app
        .handle_http(&req(
            "DELETE",
            "/api/filebrowser/space-grants",
            "share_id=s1&principal_type=user&principal=bob&prefix=",
            None,
            Some(owner()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200);

    // Revoke public link.
    let resp = running
        .app
        .handle_http(&req(
            "DELETE",
            "/api/filebrowser/share",
            &format!("token={token}"),
            None,
            Some(owner()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200);

    let msgs = drain(&rx);
    let find = |topic: &str| -> Value {
        msgs.iter()
            .find(|(t, _)| t == topic)
            .unwrap_or_else(|| panic!("missing event {topic}; got {:?}", msgs.iter().map(|(t,_)| t.clone()).collect::<Vec<_>>()))
            .1
            .clone()
    };

    let upload = find("filebrowser.upload");
    assert_eq!(upload["actor"], "owner");
    assert_eq!(upload["share_id"], "s1");
    assert_eq!(upload["path"], "up.txt");

    let download = find("filebrowser.download");
    assert_eq!(download["actor"], "owner");
    assert_eq!(download["share_id"], "s1");
    assert_eq!(download["path"], "up.txt");

    let mkdir = find("filebrowser.mkdir");
    assert_eq!(mkdir["path"], "d");
    assert_eq!(mkdir["actor"], "owner");
    assert_eq!(mkdir["share_id"], "s1");

    let rename = find("filebrowser.rename");
    assert_eq!(rename["actor"], "owner");
    assert_eq!(rename["share_id"], "s1");
    assert_eq!(rename["from"], "d");
    assert_eq!(rename["to"], "d2");

    let delete = find("filebrowser.delete");
    assert_eq!(delete["actor"], "owner");
    assert_eq!(delete["share_id"], "s1");
    assert_eq!(delete["path"], "up.txt");

    let added = find("grant_added");
    assert_eq!(added["share_id"], "s1");
    assert_eq!(added["principal_type"], "user");
    assert_eq!(added["principal"], "bob");
    assert_eq!(added["role"], "viewer");
    assert_eq!(added["prefix"], "");

    let revoked = find("grant_revoked");
    assert_eq!(revoked["share_id"], "s1");
    assert_eq!(revoked["principal"], "bob");
    assert_eq!(revoked["role"], "viewer");

    let revoked_link = find("security.share.revoked");
    assert_eq!(revoked_link["actor"], "owner");
    assert_eq!(revoked_link["token_prefix"], &token[..8]);
    assert_eq!(revoked_link["share_id"], "s1");
    assert_eq!(revoked_link["prefix"], "a.txt");
    assert_eq!(revoked_link["path"], "a.txt");
    let rev_text = serde_json::to_string(&revoked_link).unwrap();
    assert!(!rev_text.contains(&token));
    assert!(!rev_text.contains("pw-secret"));
}

#[test]
fn write_copy_batch_copy_delete_and_restore_publish_events() {
    let config_dir = TempDir::new().unwrap();
    let share_dir = TempDir::new().unwrap();
    let cfg = FrameworkConfig {
        shares: vec![share_def("s1", "Docs", share_dir.path(), "owner")],
        ..Default::default()
    };
    let bus = MessageBus::new();
    let rx = bus.sub("*");
    let running = start_in(
        config_dir.path(),
        &cfg,
        Arc::clone(&bus),
        UserStore::empty(),
    );

    // Write publishes filebrowser.write.
    let resp = running
        .app
        .handle_http(&req(
            "POST",
            "/api/filebrowser/write",
            "",
            Some(json!({"path": "src.txt", "content": "hello"})),
            Some(owner()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200, "body: {}", body_text(&resp));
    assert_eq!(std::fs::read(share_dir.path().join("src.txt")).unwrap(), b"hello");
    let msgs = drain(&rx);
    let write = msgs
        .iter()
        .find(|(t, _)| t == "filebrowser.write")
        .unwrap_or_else(|| panic!("missing filebrowser.write; got {:?}", topics(&msgs)))
        .1
        .clone();
    assert_eq!(write["actor"], "owner");
    assert_eq!(write["share_id"], "s1");
    assert_eq!(write["path"], "src.txt");

    // Copy publishes filebrowser.copy with from/to/path.
    let resp = running
        .app
        .handle_http(&req(
            "POST",
            "/api/filebrowser/copy",
            "",
            Some(json!({"from": "src.txt", "to": "copy.txt"})),
            Some(owner()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200, "body: {}", body_text(&resp));
    assert_eq!(std::fs::read(share_dir.path().join("copy.txt")).unwrap(), b"hello");
    let msgs = drain(&rx);
    let copy = msgs
        .iter()
        .find(|(t, _)| t == "filebrowser.copy")
        .unwrap_or_else(|| panic!("missing filebrowser.copy; got {:?}", topics(&msgs)))
        .1
        .clone();
    assert_eq!(copy["actor"], "owner");
    assert_eq!(copy["share_id"], "s1");
    assert_eq!(copy["from"], "src.txt");
    assert_eq!(copy["to"], "copy.txt");
    assert_eq!(copy["path"], "copy.txt");

    // Batch copy publishes one filebrowser.copy listing only successful
    // destinations plus count.
    let resp = running
        .app
        .handle_http(&req(
            "POST",
            "/api/filebrowser/batch-copy",
            "",
            Some(json!({
                "copies": [
                    {"from": "src.txt", "to": "b1.txt"},
                    {"from": "missing.txt", "to": "b3.txt"},
                    {"from": "src.txt", "to": "b2.txt"}
                ]
            })),
            Some(owner()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200, "body: {}", body_text(&resp));
    let batch_copy_resp = body_json(&resp);
    assert_eq!(batch_copy_resp["copied"].as_array().unwrap().len(), 2);
    assert_eq!(batch_copy_resp["failed"].as_array().unwrap().len(), 1);
    let msgs = drain(&rx);
    let batch_copies: Vec<&Value> = msgs
        .iter()
        .filter(|(t, _)| t == "filebrowser.copy")
        .map(|(_, p)| p)
        .collect();
    assert_eq!(batch_copies.len(), 1, "got {:?}", topics(&msgs));
    let batch_copy = batch_copies[0];
    assert_eq!(batch_copy["actor"], "owner");
    assert_eq!(batch_copy["share_id"], "s1");
    assert_eq!(batch_copy["paths"], json!(["b1.txt", "b2.txt"]));
    assert_eq!(batch_copy["count"], 2);

    // Batch delete keeps path/count and adds paths for actually deleted
    // entries only.
    let resp = running
        .app
        .handle_http(&req(
            "POST",
            "/api/filebrowser/batch-delete",
            "",
            Some(json!({"paths": ["copy.txt", "missing.txt", "b1.txt"]})),
            Some(owner()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200, "body: {}", body_text(&resp));
    let del_resp = body_json(&resp);
    assert_eq!(del_resp["deleted"], 2);
    assert_eq!(del_resp["requested"], 3);
    let msgs = drain(&rx);
    let delete = msgs
        .iter()
        .find(|(t, _)| t == "filebrowser.delete")
        .unwrap_or_else(|| panic!("missing filebrowser.delete; got {:?}", topics(&msgs)))
        .1
        .clone();
    assert_eq!(delete["actor"], "owner");
    assert_eq!(delete["share_id"], "s1");
    assert_eq!(delete["path"], "copy.txt,missing.txt,b1.txt");
    assert_eq!(delete["paths"], json!(["copy.txt", "b1.txt"]));
    assert_eq!(delete["count"], 2);
    assert!(!share_dir.path().join("copy.txt").exists());
    assert!(!share_dir.path().join("b1.txt").exists());

    // Restore publishes filebrowser.restore with the restored path.
    let list = running
        .app
        .handle_http(&req(
            "GET",
            "/api/filebrowser/trash",
            "",
            None,
            Some(owner()),
        ))
        .unwrap();
    assert_eq!(list.status, 200, "body: {}", body_text(&list));
    let entries = body_json(&list)["entries"].as_array().unwrap().clone();
    let entry = entries
        .iter()
        .find(|e| e["original_path"] == "copy.txt")
        .expect("trash entry for copy.txt");
    let id = entry["id"].as_str().unwrap().to_string();
    let resp = running
        .app
        .handle_http(&req(
            "POST",
            &format!("/api/filebrowser/trash/{id}/restore"),
            "",
            Some(json!({})),
            Some(owner()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200, "body: {}", body_text(&resp));
    assert_eq!(body_json(&resp)["path"], "copy.txt");
    assert!(share_dir.path().join("copy.txt").is_file());
    let msgs = drain(&rx);
    let restore = msgs
        .iter()
        .find(|(t, _)| t == "filebrowser.restore")
        .unwrap_or_else(|| panic!("missing filebrowser.restore; got {:?}", topics(&msgs)))
        .1
        .clone();
    assert_eq!(restore["actor"], "owner");
    assert_eq!(restore["share_id"], "s1");
    assert_eq!(restore["path"], "copy.txt");
}

fn topics(msgs: &[(String, Value)]) -> Vec<String> {
    msgs.iter().map(|(t, _)| t.clone()).collect()
}

#[test]
fn trash_is_isolated_per_share() {
    let config_dir = TempDir::new().unwrap();
    let share1 = TempDir::new().unwrap();
    let share2 = TempDir::new().unwrap();
    std::fs::write(share1.path().join("a.txt"), b"a").unwrap();
    std::fs::write(share2.path().join("b.txt"), b"b").unwrap();
    let cfg = FrameworkConfig {
        shares: vec![
            share_def("s1", "One", share1.path(), "alice"),
            share_def("s2", "Two", share2.path(), "alice"),
        ],
        ..Default::default()
    };
    let alice = auth("alice", &["user"]);
    let bus = MessageBus::new();
    let running = start_in(config_dir.path(), &cfg, bus, UserStore::empty());

    let resp = running
        .app
        .handle_http(&req(
            "DELETE",
            "/api/filebrowser/delete",
            "share=s1&path=a.txt",
            None,
            Some(alice.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200);

    let list = |share: &str| -> Vec<Value> {
        let resp = running
            .app
            .handle_http(&req(
                "GET",
                "/api/filebrowser/trash",
                &format!("share={share}"),
                None,
                Some(alice.clone()),
            ))
            .unwrap();
        assert_eq!(resp.status, 200);
        body_json(&resp)["entries"].as_array().unwrap().clone()
    };
    assert_eq!(list("s1").len(), 1);
    assert!(list("s2").is_empty());

    let resp = running
        .app
        .handle_http(&req(
            "DELETE",
            "/api/filebrowser/delete",
            "share=s2&path=b.txt",
            None,
            Some(alice.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(list("s1").len(), 1);
    assert_eq!(list("s2").len(), 1);

    // Restore in s1 only affects s1's filesystem.
    let entries = list("s1");
    let id = entries[0]["id"].as_str().unwrap();
    let resp = running
        .app
        .handle_http(&req(
            "POST",
            &format!("/api/filebrowser/trash/{id}/restore"),
            "share=s1",
            Some(json!({})),
            Some(alice),
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
    assert!(share1.path().join("a.txt").exists());
    assert!(!share2.path().join("b.txt").exists());
}