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

fn scope(legacy: bool, share_id: Option<&str>, auth: Option<AuthContext>) -> RequestScope {
    RequestScope {
        root: PathBuf::from("/tmp"),
        legacy,
        share_id: share_id.map(|s| s.to_string()),
        auth,
    }
}

#[test]
fn scope_helper_edge_branches() {
    let app = FileBrowserApp::new(&FrameworkConfig::default());

    let legacy = scope(true, None, None);
    assert!(app.scope_is_owner_or_admin(&legacy));
    assert!(app.scope_can_access_share(&legacy));
    assert_eq!(app.scope_role(&legacy, None), Role::Editor);
    assert!(app.check_read(&legacy, None).is_ok());
    assert!(app.check_write(&legacy, None, true).is_ok());

    let no_auth = scope(false, Some("s1"), None);
    assert!(!app.scope_is_owner_or_admin(&no_auth));
    assert!(!app.scope_can_access_share(&no_auth));
    assert_eq!(app.scope_role(&no_auth, None), Role::None);
    assert_eq!(app.check_read(&no_auth, None).unwrap_err().status, 403);
    assert_eq!(
        app.check_write(&no_auth, None, false).unwrap_err().status,
        403
    );

    let no_share = scope(false, None, Some(ctx("bob", &["user"])));
    assert!(!app.scope_is_owner_or_admin(&no_share));
    assert!(!app.scope_can_access_share(&no_share));
    assert_eq!(app.scope_role(&no_share, None), Role::None);

    let admin_scope = scope(false, Some("missing"), Some(ctx("admin", &["admin"])));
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
    let admin_scope = scope(false, Some("s1"), Some(ctx("admin", &["admin", "user"])));
    let rp = RelPath::parse("dir").unwrap();
    assert!(app.check_write(&admin_scope, Some(&rp), true).is_ok());
    assert!(app
        .check_write(
            &scope(false, Some("s1"), Some(ctx("bob", &["user"]))),
            Some(&rp),
            false
        )
        .is_err());

    // publish_bus is a no-op without a bus.
    app.publish_bus("test.topic", serde_json::json!({"ok": true}));
    // Password failure window reset branch via direct map access.
    app.password_attempts.write().insert(
        "t".into(),
        PasswordAttempt {
            count: 5,
            window_start_ms: 0,
        },
    );
    assert!(app.password_attempt_allowed("t"));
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
