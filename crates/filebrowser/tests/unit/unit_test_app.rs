use super::*;
use bytehive_core::safefs::RelPath;
use bytehive_core::shares::Role;
use bytehive_core::users::{AuthContext, AuthMethod};

fn ctx(username: &str, groups: &[&str]) -> AuthContext {
    AuthContext {
        username: username.into(),
        display_name: username.into(),
        groups: groups.iter().map(|g| g.to_string()).collect(),
        method: AuthMethod::Session,
    }
}

fn scope(share_id: Option<&str>, auth: Option<AuthContext>) -> RequestScope {
    RequestScope {
        root: PathBuf::from("/tmp"),
        share_id: share_id.map(|s| s.to_string()),
        auth,
    }
}

#[test]
fn scope_helper_edge_branches() {
    let app = FileBrowserApp::new(&FrameworkConfig::default());

    let no_auth = scope(Some("s1"), None);
    assert!(!app.scope_is_owner_or_admin(&no_auth));
    assert!(!app.scope_can_access_share(&no_auth));
    assert_eq!(app.scope_role(&no_auth, None), Role::None);
    assert_eq!(app.check_read(&no_auth, None).unwrap_err().status, 403);
    assert_eq!(
        app.check_write(&no_auth, None, false).unwrap_err().status,
        403
    );

    let no_share = scope(None, Some(ctx("bob", &["user"])));
    assert!(!app.scope_is_owner_or_admin(&no_share));
    assert!(!app.scope_can_access_share(&no_share));
    assert_eq!(app.scope_role(&no_share, None), Role::None);

    let admin_scope = scope(Some("missing"), Some(ctx("admin", &["admin"])));
    assert!(app.scope_is_owner_or_admin(&admin_scope));
    assert!(app.scope_can_access_share(&admin_scope));

    // Real share store so the is_dir descendant check path runs.
    let cfg = FrameworkConfig {
        shares: vec![bytehive_core::ShareDef {
            id: "s1".into(),
            name: "S".into(),
            path: "/tmp/share".into(),
            owner: "owner".into(),
        }],
        grants: vec![bytehive_core::GrantDef {
            share_id: "s1".into(),
            principal_type: "user".into(),
            principal: "bob".into(),
            role: "viewer".into(),
            prefix: "".into(),
        }],
        ..Default::default()
    };
    let app = FileBrowserApp::new(&cfg);
    let admin_scope = scope(Some("s1"), Some(ctx("admin", &["admin", "user"])));
    let rp = RelPath::parse("dir").unwrap();
    assert!(app.check_write(&admin_scope, Some(&rp), true).is_ok());
    assert!(app
        .check_write(
            &scope(Some("s1"), Some(ctx("bob", &["user"]))),
            Some(&rp),
            false
        )
        .is_err());

    // publish_bus is a no-op without a bus.
    app.publish_bus("test.topic", serde_json::json!({"ok": true}));
    // Password limiter allows the configured attempts per key, then blocks
    // until cleared after a success.
    let key = "t|unknown";
    for _ in 0..SHARE_PASSWORD_MAX_ATTEMPTS {
        assert!(app.password_limiter.check_and_record(key).is_ok());
    }
    assert!(app.password_limiter.check_and_record(key).is_err());
    app.password_limiter.clear(key);
    assert!(app.password_limiter.check_and_record(key).is_ok());
    // on_message is a no-op.
    let msg = Arc::new(BusMessage {
        id: 1,
        source: "x".into(),
        topic: "y".into(),
        payload: serde_json::Value::Null,
        timestamp_ms: 0,
    });
    app.on_message(&msg);
}

#[test]
fn with_path_locks_dedups_sorts_and_cleans_up_entries() {
    let app = FileBrowserApp::new(&FrameworkConfig::default());
    let key_a = FileBrowserApp::path_lock_key("s1", &RelPath::parse("a").unwrap());
    let key_b = FileBrowserApp::path_lock_key("s1", &RelPath::parse("b").unwrap());
    assert_ne!(key_a, key_b);
    let resp = app.with_path_locks(
        &[key_b.clone(), key_a.clone(), key_b.clone()],
        || HttpResponse::ok_json(json!({"ok": true})),
    );
    assert_eq!(resp.status, 200);
    assert!(
        app.write_locks.lock().is_empty(),
        "lock entries must be cleaned up after release"
    );
    let resp = app.with_path_locks(&[], || HttpResponse::ok_json(json!({"ok": true})));
    assert_eq!(resp.status, 200);
    assert!(app.write_locks.lock().is_empty());
}
