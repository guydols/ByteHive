use bytehive_core::shares::Role;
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

fn user(username: &str, id: &str) -> UserEntry {
    UserEntry {
        username: username.into(),
        password_hash: String::new(),
        display_name: format!("{username} Display"),
        id: id.into(),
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

fn grant(share_id: &str, pt: &str, principal: &str, role: &str, prefix: &str) -> GrantDef {
    GrantDef {
        share_id: share_id.into(),
        principal_type: pt.into(),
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

fn create_link(app: &FileBrowserApp, auth: AuthContext, extra: Value) -> (String, PublicLink) {
    let mut body = json!({"share": "s1", "prefix": "f.txt"});
    if let Some(obj) = body.as_object_mut() {
        if let Some(extra_obj) = extra.as_object() {
            for (k, v) in extra_obj {
                obj.insert(k.clone(), v.clone());
            }
        }
    }
    let resp = app
        .handle_http(&req(
            "POST",
            "/api/filebrowser/share",
            "",
            Some(body),
            Some(auth),
        ))
        .unwrap();
    assert_eq!(resp.status, 200, "create link failed: {}", body_text(&resp));
    let token = body_json(&resp)["token"].as_str().unwrap().to_string();
    let link = app.shares.read().get(&token).cloned().unwrap();
    (token, link)
}

fn list_shares(app: &FileBrowserApp, caller: Option<AuthContext>) -> (u16, Value, String) {
    let resp = app
        .handle_http(&req(
            "GET",
            "/api/filebrowser/shares",
            "",
            None,
            caller,
        ))
        .unwrap();
    let text = body_text(&resp);
    (resp.status, body_json(&resp), text)
}

fn link_json(
    token: &str,
    created_by: &str,
    created_user_id: Option<&str>,
) -> Value {
    let mut v = json!({
        "token": token,
        "share_id": "s1",
        "prefix": "f.txt",
        "path": "f.txt",
        "is_dir": false,
        "name": "f.txt",
        "password_protected": false,
        "password_hash": null,
        "expires_ms": null,
        "created_by": created_by,
        "created_ms": now_ms(),
        "download_count": 0
    });
    if let Some(id) = created_user_id {
        v["created_user_id"] = json!(id);
    }
    v
}

fn insert_link(
    app: &FileBrowserApp,
    token: &str,
    created_by: &str,
    created_user_id: &str,
) -> PublicLink {
    let link = PublicLink {
        token: token.into(),
        share_id: "s1".into(),
        prefix: "f.txt".into(),
        path: "f.txt".into(),
        is_dir: false,
        name: "f.txt".into(),
        password_protected: false,
        password_hash: None,
        expires_ms: None,
        created_by: created_by.into(),
        created_user_id: created_user_id.into(),
        created_ms: now_ms(),
        download_count: 0,
    };
    app.shares.write().insert(token.into(), link.clone());
    link
}

#[test]
fn creator_ids_assign_uuid_label_and_empty_without_users() {
    let share_dir = TempDir::new().unwrap();
    std::fs::write(share_dir.path().join("f.txt"), b"content").unwrap();
    std::fs::write(share_dir.path().join("g.txt"), b"content").unwrap();
    let cfg = FrameworkConfig {
        shares: vec![share_def("s1", "Docs", share_dir.path(), "owner")],
        grants: vec![
            grant("s1", "user", "alice", "editor", ""),
            grant("s1", "user", "ghost", "editor", ""),
        ],
        ..Default::default()
    };
    let users = UserStore::new(
        vec![user("alice", "id-alice")],
        vec![],
        vec![],
        None,
        String::new(),
    );
    let config_dir = TempDir::new().unwrap();
    let running = start_in(
        config_dir.path(),
        &cfg,
        MessageBus::new(),
        Arc::clone(&users),
    );

    let (_tok, link) = create_link(&running.app, auth("alice", &["user"]), json!({}));
    assert_eq!(link.created_by, "alice");
    assert_eq!(link.created_user_id, "id-alice");

    let (_tok, link) = create_link(&running.app, auth("ghost", &["user"]), json!({}));
    assert_eq!(link.created_by, "ghost");
    assert_eq!(link.created_user_id, "label:ghost");

    let resp = running
        .app
        .handle_http(&req(
            "POST",
            "/api/filebrowser/batch-share",
            "",
            Some(json!({"share": "s1", "paths": ["g.txt"]})),
            Some(auth("alice", &["user"])),
        ))
        .unwrap();
    assert_eq!(resp.status, 200, "{}", body_text(&resp));
    let token = body_json(&resp)["shares"][0]["token"]
        .as_str()
        .unwrap()
        .to_string();
    let link = running.app.shares.read().get(&token).cloned().unwrap();
    assert_eq!(link.created_user_id, "id-alice");

    // Without populated users, the stable id stays empty for compatibility.
    let empty_dir = TempDir::new().unwrap();
    let empty_cfg = FrameworkConfig {
        shares: vec![share_def("s1", "Docs", share_dir.path(), "owner")],
        grants: vec![grant("s1", "user", "alice", "editor", "")],
        ..Default::default()
    };
    let empty_running = start_in(
        empty_dir.path(),
        &empty_cfg,
        MessageBus::new(),
        UserStore::empty(),
    );
    let (_tok, link) = create_link(&empty_running.app, auth("alice", &["user"]), json!({}));
    assert_eq!(link.created_by, "alice");
    assert_eq!(link.created_user_id, "");
}

#[test]
fn startup_migration_binds_legacy_and_prunes_unknown_creators() {
    let share_dir = TempDir::new().unwrap();
    std::fs::write(share_dir.path().join("f.txt"), b"content").unwrap();
    let cfg = FrameworkConfig {
        shares: vec![share_def("s1", "Docs", share_dir.path(), "owner")],
        ..Default::default()
    };
    let users = UserStore::new(
        vec![user("alice", "id-alice"), user("bob", "id-bob")],
        vec![],
        vec![],
        None,
        String::new(),
    );
    let config_dir = TempDir::new().unwrap();
    let links = vec![
        link_json("legacyalice", "alice", None),
        link_json("legacyghost", "ghost", None),
        link_json(
            "staleuuid",
            "alice",
            Some("00000000-0000-4000-8000-000000000000"),
        ),
        link_json("knownalice", "alice", Some("id-alice")),
        link_json("labelbob", "bob", Some("label:bob")),
    ];
    std::fs::write(
        config_dir.path().join("filebrowser_links.json"),
        serde_json::to_vec_pretty(&links).unwrap(),
    )
    .unwrap();

    let running = start_in(config_dir.path(), &cfg, MessageBus::new(), users);
    let guard = running.app.shares.read();
    assert_eq!(guard.len(), 2, "tokens: {:?}", guard.keys().collect::<Vec<_>>());
    assert_eq!(guard.get("legacyalice").unwrap().created_user_id, "id-alice");
    assert_eq!(guard.get("knownalice").unwrap().created_user_id, "id-alice");
    // A label link shadowed by a real user with that username is revoked.
    assert!(!guard.contains_key("labelbob"));
    assert!(!guard.contains_key("legacyghost"));
    assert!(!guard.contains_key("staleuuid"));
    drop(guard);

    let persisted: Vec<Value> = serde_json::from_slice(
        &std::fs::read(config_dir.path().join("filebrowser_links.json")).unwrap(),
    )
    .unwrap();
    let tokens: Vec<&str> = persisted
        .iter()
        .map(|v| v["token"].as_str().unwrap())
        .collect();
    assert_eq!(tokens.len(), 2);
    let legacy = persisted
        .iter()
        .find(|v| v["token"] == "legacyalice")
        .unwrap();
    assert_eq!(legacy["created_user_id"], "id-alice");
    assert!(!tokens.contains(&"legacyghost"));
    assert!(!tokens.contains(&"staleuuid"));
    assert!(!tokens.contains(&"labelbob"));
}

#[test]
fn startup_reconcile_revokes_label_link_shadowed_by_real_user() {
    let share_dir = TempDir::new().unwrap();
    std::fs::write(share_dir.path().join("f.txt"), b"content").unwrap();
    let cfg = FrameworkConfig {
        shares: vec![share_def("s1", "Docs", share_dir.path(), "owner")],
        ..Default::default()
    };
    let users = UserStore::new(
        vec![user("ghost", "id-ghost"), user("nobody", "id-nobody")],
        vec![],
        vec![],
        None,
        String::new(),
    );
    let config_dir = TempDir::new().unwrap();
    let links = vec![
        link_json("shadowed", "ghost", Some("label:ghost")),
        link_json("unshadowed", "phantom", Some("label:phantom")),
    ];
    std::fs::write(
        config_dir.path().join("filebrowser_links.json"),
        serde_json::to_vec_pretty(&links).unwrap(),
    )
    .unwrap();
    let running = start_in(config_dir.path(), &cfg, MessageBus::new(), users);
    {
        let guard = running.app.shares.read();
        assert!(!guard.contains_key("shadowed"), "label link with real user must be revoked");
        assert_eq!(
            guard.get("unshadowed").unwrap().created_user_id,
            "label:phantom"
        );
    }
    let persisted: Vec<Value> = serde_json::from_slice(
        &std::fs::read(config_dir.path().join("filebrowser_links.json")).unwrap(),
    )
    .unwrap();
    let tokens: Vec<&str> = persisted
        .iter()
        .map(|v| v["token"].as_str().unwrap())
        .collect();
    assert!(!tokens.contains(&"shadowed"));
    assert!(tokens.contains(&"unshadowed"));
}

#[test]
fn share_list_visibility_owner_creator_admin_and_grant_removal() {
    let share_dir = TempDir::new().unwrap();
    std::fs::write(share_dir.path().join("f.txt"), b"content").unwrap();
    let cfg = FrameworkConfig {
        shares: vec![share_def("s1", "Docs", share_dir.path(), "owner")],
        grants: vec![
            grant("s1", "user", "alice", "editor", ""),
            grant("s1", "user", "bob", "editor", ""),
        ],
        ..Default::default()
    };
    let users = UserStore::new(
        vec![user("alice", "id-alice"), user("bob", "id-bob")],
        vec![],
        vec![],
        None,
        String::new(),
    );
    let config_dir = TempDir::new().unwrap();
    let running = start_in(config_dir.path(), &cfg, MessageBus::new(), users);

    let (token_a, link_a) = create_link(
        &running.app,
        auth("alice", &["user"]),
        json!({"password": "pw-secret"}),
    );
    let (token_b, _link_b) = create_link(&running.app, auth("bob", &["user"]), json!({}));
    let password_hash = link_a.password_hash.clone().unwrap();

    // Creator sees only their own link, marked manageable, no hash.
    let (status, j, text) = list_shares(&running.app, Some(auth("alice", &["user"])));
    assert_eq!(status, 200);
    let shares = j["shares"].as_array().unwrap();
    assert_eq!(shares.len(), 1);
    assert_eq!(shares[0]["token"], token_a);
    assert_eq!(shares[0]["can_manage"], true);
    assert!(shares[0].get("password_hash").is_none());
    assert!(!text.contains("password_hash"));
    assert!(!text.contains("$argon2"));
    assert!(!text.contains(&password_hash));
    assert!(!text.contains(&token_b));

    // Share owner sees all links in their share.
    let (status, j, text) = list_shares(&running.app, Some(owner()));
    assert_eq!(status, 200);
    let shares = j["shares"].as_array().unwrap();
    assert_eq!(shares.len(), 2);
    assert!(shares.iter().any(|s| s["token"] == token_a));
    assert!(shares.iter().any(|s| s["token"] == token_b));
    assert!(shares.iter().all(|s| s["can_manage"] == true));
    assert!(!text.contains("password_hash"));
    assert!(!text.contains(&password_hash));

    // Admin sees all links.
    let (status, j, _) = list_shares(&running.app, Some(admin()));
    assert_eq!(status, 200);
    assert_eq!(j["shares"].as_array().unwrap().len(), 2);

    // Unrelated user gets an empty list with no tokens at all.
    let (status, j, text) = list_shares(&running.app, Some(auth("eve", &["user"])));
    assert_eq!(status, 200);
    assert_eq!(j["shares"].as_array().unwrap().len(), 0);
    assert!(!text.contains(&token_a));
    assert!(!text.contains(&token_b));
    assert!(!text.contains("password_hash"));

    // Removing the creator's read access at the link path hides it.
    running
        .app
        .share_store()
        .add_grant("s1", "user", "alice", Role::None, "f.txt")
        .unwrap();
    let (status, j, text) = list_shares(&running.app, Some(auth("alice", &["user"])));
    assert_eq!(status, 200);
    assert_eq!(j["shares"].as_array().unwrap().len(), 0);
    assert!(!text.contains(&token_a));
    // Owner still sees both links under the new ACL state.
    let (_, j, _) = list_shares(&running.app, Some(owner()));
    assert_eq!(j["shares"].as_array().unwrap().len(), 2);
}

#[test]
fn delete_share_owner_creator_admin_and_legacy_allowed_others_denied() {
    let share_dir = TempDir::new().unwrap();
    std::fs::write(share_dir.path().join("f.txt"), b"content").unwrap();
    let cfg = FrameworkConfig {
        shares: vec![share_def("s1", "Docs", share_dir.path(), "owner")],
        grants: vec![
            grant("s1", "user", "alice", "editor", ""),
            grant("s1", "user", "bob", "editor", ""),
        ],
        ..Default::default()
    };
    let users = UserStore::new(
        vec![user("alice", "id-alice"), user("bob", "id-bob")],
        vec![],
        vec![],
        None,
        String::new(),
    );
    let config_dir = TempDir::new().unwrap();
    let running = start_in(
        config_dir.path(),
        &cfg,
        MessageBus::new(),
        Arc::clone(&users),
    );

    // Owner (not admin) can delete another creator's link.
    let (token_owner, _) = create_link(&running.app, auth("alice", &["user"]), json!({}));
    let resp = running
        .app
        .handle_http(&req(
            "DELETE",
            "/api/filebrowser/share",
            &format!("token={token_owner}"),
            None,
            Some(owner()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200, "{}", body_text(&resp));
    assert!(!running.app.shares.read().contains_key(&token_owner));

    // Creator can delete their own link by stable id.
    let (token_creator, _) = create_link(&running.app, auth("alice", &["user"]), json!({}));
    let resp = running
        .app
        .handle_http(&req(
            "DELETE",
            "/api/filebrowser/share",
            &format!("token={token_creator}"),
            None,
            Some(auth("alice", &["user"])),
        ))
        .unwrap();
    assert_eq!(resp.status, 200, "{}", body_text(&resp));
    assert!(!running.app.shares.read().contains_key(&token_creator));

    // Admin can delete anybody's link.
    let (token_admin, _) = create_link(&running.app, auth("bob", &["user"]), json!({}));
    let resp = running
        .app
        .handle_http(&req(
            "DELETE",
            "/api/filebrowser/share",
            &format!("token={token_admin}"),
            None,
            Some(admin()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200, "{}", body_text(&resp));
    assert!(!running.app.shares.read().contains_key(&token_admin));

    // Other users are denied unless owner/admin/creator.
    let (token_denied, _) = create_link(&running.app, auth("alice", &["user"]), json!({}));
    let resp = running
        .app
        .handle_http(&req(
            "DELETE",
            "/api/filebrowser/share",
            &format!("token={token_denied}"),
            None,
            Some(auth("eve", &["user"])),
        ))
        .unwrap();
    assert_eq!(resp.status, 401);
    assert!(running.app.shares.read().contains_key(&token_denied));

    // Legacy link without created_user_id falls back to created_by username.
    insert_link(&running.app, "legacytok", "legacy", "");
    let resp = running
        .app
        .handle_http(&req(
            "DELETE",
            "/api/filebrowser/share",
            "token=legacytok",
            None,
            Some(auth("legacy", &["user"])),
        ))
        .unwrap();
    assert_eq!(resp.status, 200, "{}", body_text(&resp));
    assert!(!running.app.shares.read().contains_key("legacytok"));

    // Same username with a new stable id cannot delete an old-id link.
    let (token_old_id, _) = create_link(&running.app, auth("alice", &["user"]), json!({}));
    users.remove_user("alice").unwrap();
    users.add_user(user("alice", "id-alice-new")).unwrap();
    let resp = running
        .app
        .handle_http(&req(
            "DELETE",
            "/api/filebrowser/share",
            &format!("token={token_old_id}"),
            None,
            Some(auth("alice", &["user"])),
        ))
        .unwrap();
    assert_eq!(resp.status, 401);
    assert!(running.app.shares.read().contains_key(&token_old_id));
}

#[test]
fn user_deleted_event_revokes_creator_links_and_persists() {
    let share_dir = TempDir::new().unwrap();
    std::fs::write(share_dir.path().join("f.txt"), b"secret body").unwrap();
    let cfg = FrameworkConfig {
        shares: vec![share_def("s1", "Docs", share_dir.path(), "owner")],
        grants: vec![
            grant("s1", "user", "alice", "editor", ""),
            grant("s1", "user", "bob", "editor", ""),
        ],
        ..Default::default()
    };
    let users = UserStore::new(
        vec![user("alice", "id-alice"), user("bob", "id-bob")],
        vec![],
        vec![],
        None,
        String::new(),
    );
    let config_dir = TempDir::new().unwrap();
    let bus = MessageBus::new();
    let rx = bus.sub("*");
    let running = start_in(
        config_dir.path(),
        &cfg,
        Arc::clone(&bus),
        Arc::clone(&users),
    );

    let (token_alice, _) = create_link(&running.app, auth("alice", &["user"]), json!({}));
    let (token_bob, _) = create_link(&running.app, auth("bob", &["user"]), json!({}));
    insert_link(&running.app, "legacyalice", "alice", "");
    insert_link(&running.app, "labelalice", "alice", "label:alice");

    bus.publish(
        "core",
        "core.user.deleted",
        json!({"username": "alice", "user_id": "id-alice"}),
    );

    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let guard = running.app.shares.read();
        let done = !guard.contains_key(&token_alice)
            && !guard.contains_key("legacyalice")
            && !guard.contains_key("labelalice")
            && guard.contains_key(&token_bob);
        drop(guard);
        if done {
            break;
        }
        assert!(Instant::now() < deadline, "user deletion not processed in time");
        std::thread::sleep(Duration::from_millis(10));
    }

    // Access to the revoked token fails without leaking file content.
    let resp = running
        .app
        .handle_http(&req(
            "GET",
            &format!("/api/filebrowser/s/{token_alice}"),
            "",
            None,
            None,
        ))
        .unwrap();
    assert!(resp.content_type.contains("text/html"));
    assert!(!body_text(&resp).contains("secret body"));

    let persisted: Vec<Value> = serde_json::from_slice(
        &std::fs::read(config_dir.path().join("filebrowser_links.json")).unwrap(),
    )
    .unwrap();
    let tokens: Vec<&str> = persisted
        .iter()
        .map(|v| v["token"].as_str().unwrap())
        .collect();
    assert!(!tokens.contains(&token_alice.as_str()));
    assert!(!tokens.contains(&"legacyalice"));
    assert!(tokens.contains(&token_bob.as_str()));
    // Label links matching the deleted username are revoked too so deleting
    // and recreating the user cannot revive them.
    assert!(!tokens.contains(&"labelalice"));

    // security.share.revoked events carry only token prefixes.
    let mut revoked = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        while let Ok(msg) = rx.try_recv() {
            if msg.topic == "security.share.revoked"
                && msg.payload.get("reason").and_then(|v| v.as_str()) == Some("creator_deleted")
            {
                revoked.push(msg.payload.clone());
            }
        }
        if revoked.iter().any(|p| p["token_prefix"] == &token_alice[..8])
            && revoked.iter().any(|p| p["token_prefix"] == "legacyalice"[..8])
        {
            break;
        }
        assert!(Instant::now() < deadline, "missing revocation events: {revoked:?}");
        std::thread::sleep(Duration::from_millis(10));
    }
    for payload in &revoked {
        let serialized = serde_json::to_string(payload).unwrap();
        assert!(!serialized.contains(&token_alice));
        assert!(!serialized.contains("legacyalice"));
        assert!(!serialized.contains("secret body"));
    }
}

#[test]
fn access_revalidation_rejects_recreated_username_and_uses_current_groups() {
    let share_dir = TempDir::new().unwrap();
    std::fs::write(share_dir.path().join("f.txt"), b"secret body").unwrap();
    let cfg = FrameworkConfig {
        shares: vec![share_def("s1", "Docs", share_dir.path(), "owner")],
        grants: vec![grant("s1", "user", "alice", "editor", "")],
        ..Default::default()
    };
    let users = UserStore::new(
        vec![user("alice", "id-alice")],
        vec![],
        vec![],
        None,
        String::new(),
    );
    let config_dir = TempDir::new().unwrap();
    let running = start_in(
        config_dir.path(),
        &cfg,
        MessageBus::new(),
        Arc::clone(&users),
    );

    // Old UUID link for alice stops working once alice is recreated with a
    // new stable id (even though the username matches).
    let (old_token, link) = create_link(&running.app, auth("alice", &["user"]), json!({}));
    assert_eq!(link.created_user_id, "id-alice");
    users.remove_user("alice").unwrap();
    users.add_user(user("alice", "id-alice-new")).unwrap();
    let resp = running
        .app
        .handle_http(&req(
            "GET",
            &format!("/api/filebrowser/s/{old_token}"),
            "",
            None,
            None,
        ))
        .unwrap();
    assert_eq!(resp.status, 404);
    assert!(resp.content_type.contains("text/html"));
    assert!(!body_text(&resp).contains("secret body"));
    assert!(!running.app.shares.read().contains_key(&old_token));

    // Label links resolve groups from the current user store on every access.
    users
        .add_group(Group {
            name: "team".into(),
            description: "Team".into(),
            members: vec!["member1".into()],
        })
        .unwrap();
    running
        .app
        .share_store()
        .add_grant("s1", "group", "team", Role::Viewer, "")
        .unwrap();
    insert_link(&running.app, "labeltok", "member1", "label:member1");
    let resp = running
        .app
        .handle_http(&req("GET", "/api/filebrowser/s/labeltok", "", None, None))
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(body_bytes(resp), b"secret body");
    users.remove_member_from_group("team", "member1").unwrap();
    let resp = running
        .app
        .handle_http(&req("GET", "/api/filebrowser/s/labeltok", "", None, None))
        .unwrap();
    assert_eq!(resp.status, 404);

    // Empty legacy links bind to the current user id on access and persist
    // that binding best-effort.
    users.add_user(user("legacy", "id-legacy")).unwrap();
    running
        .app
        .share_store()
        .add_grant("s1", "user", "legacy", Role::Viewer, "")
        .unwrap();
    insert_link(&running.app, "legacytok", "legacy", "");
    let resp = running
        .app
        .handle_http(&req("GET", "/api/filebrowser/s/legacytok", "", None, None))
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(body_bytes(resp), b"secret body");
    assert_eq!(
        running
            .app
            .shares
            .read()
            .get("legacytok")
            .unwrap()
            .created_user_id,
        "id-legacy"
    );
    let persisted = std::fs::read_to_string(config_dir.path().join("filebrowser_links.json")).unwrap();
    assert!(persisted.contains("id-legacy"), "persisted: {persisted}");

    // Legacy links whose creator username no longer exists are rejected.
    insert_link(&running.app, "missinglegacy", "ghost-user", "");
    let resp = running
        .app
        .handle_http(&req(
            "GET",
            "/api/filebrowser/s/missinglegacy",
            "",
            None,
            None,
        ))
        .unwrap();
    assert_eq!(resp.status, 404);
    assert!(!running.app.shares.read().contains_key("missinglegacy"));
}

#[test]
fn label_creator_links_invalidated_by_real_user_and_not_revived() {
    let share_dir = TempDir::new().unwrap();
    std::fs::write(share_dir.path().join("f.txt"), b"secret body").unwrap();
    let cfg = FrameworkConfig {
        shares: vec![share_def("s1", "Docs", share_dir.path(), "owner")],
        grants: vec![
            grant("s1", "user", "ghost", "editor", ""),
            grant("s1", "user", "phantom", "editor", ""),
            grant("s1", "user", "member1", "editor", ""),
        ],
        ..Default::default()
    };
    let users = UserStore::new(
        vec![user("admin", "id-admin")],
        vec![],
        vec![],
        None,
        String::new(),
    );
    let config_dir = TempDir::new().unwrap();
    let bus = MessageBus::new();
    let running = start_in(
        config_dir.path(),
        &cfg,
        Arc::clone(&bus),
        Arc::clone(&users),
    );

    // No real user named ghost: label creator is valid and can access.
    let (token_ghost, link) = create_link(&running.app, auth("ghost", &["user"]), json!({}));
    assert_eq!(link.created_user_id, "label:ghost");
    let resp = running
        .app
        .handle_http(&req(
            "GET",
            &format!("/api/filebrowser/s/{token_ghost}"),
            "",
            None,
            None,
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(body_bytes(resp), b"secret body");

    // Access-time resolution invalidates the label as soon as a real user with
    // the same username exists, and the link no longer belongs to that user.
    users.add_user(user("ghost", "id-ghost")).unwrap();
    let (status, listed, text) =
        list_shares(&running.app, Some(auth("ghost", &["user"])));
    assert_eq!(status, 200, "{text}");
    assert!(
        !listed["shares"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["token"] == token_ghost),
        "real user must not own shadowed label link: {listed}"
    );
    let resp = running
        .app
        .handle_http(&req(
            "GET",
            &format!("/api/filebrowser/s/{token_ghost}"),
            "",
            None,
            None,
        ))
        .unwrap();
    assert_eq!(resp.status, 404);
    assert!(!body_text(&resp).contains("secret body"));
    assert!(!running.app.shares.read().contains_key(&token_ghost));

    // core.user.created proactively revokes the label link and persists it.
    let (token_phantom, link) = create_link(&running.app, auth("phantom", &["user"]), json!({}));
    assert_eq!(link.created_user_id, "label:phantom");
    users.add_user(user("phantom", "id-phantom")).unwrap();
    bus.publish(
        "core",
        "core.user.created",
        json!({"username": "phantom", "display_name": "phantom"}),
    );
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if !running.app.shares.read().contains_key(&token_phantom) {
            break;
        }
        assert!(Instant::now() < deadline, "core.user.created did not revoke label link");
        std::thread::sleep(Duration::from_millis(10));
    }
    let persisted: Vec<Value> = serde_json::from_slice(
        &std::fs::read(config_dir.path().join("filebrowser_links.json")).unwrap(),
    )
    .unwrap();
    assert!(!persisted
        .iter()
        .any(|v| v["token"] == token_phantom.as_str()));

    // A label link that existed while the real user was present is revoked on
    // deletion too, so deleting and recreating the user cannot revive it.
    insert_link(&running.app, "stale_phantom", "phantom", "label:phantom");
    bus.publish(
        "core",
        "core.user.deleted",
        json!({"username": "phantom", "user_id": "id-phantom"}),
    );
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if !running.app.shares.read().contains_key("stale_phantom") {
            break;
        }
        assert!(Instant::now() < deadline, "core.user.deleted did not revoke label link");
        std::thread::sleep(Duration::from_millis(10));
    }
    users.remove_user("phantom").unwrap();
    users.add_user(user("phantom", "id-phantom-2")).unwrap();
    bus.publish(
        "core",
        "core.user.created",
        json!({"username": "phantom", "display_name": "phantom"}),
    );
    std::thread::sleep(Duration::from_millis(50));
    assert!(!running.app.shares.read().contains_key(&token_phantom));
    assert!(!running.app.shares.read().contains_key("stale_phantom"));
}
