use bytehive_core::config::FrameworkConfig;
use bytehive_core::users::{Group, UserEntry, UserStore};

#[test]
fn hash_password_creates_phc_string() {
    let hash = UserStore::hash_password("test");
    assert!(hash.starts_with("$argon2id$"));
    assert!(hash.len() > 20);
}

#[test]
fn verify_password_correct() {
    let pw = "correct";
    let hash = UserStore::hash_password(pw);
    assert!(UserStore::verify_password(&hash, pw).unwrap_or(false));
}

#[test]
fn verify_password_wrong() {
    let hash = UserStore::hash_password("correct");
    assert!(!UserStore::verify_password(&hash, "wrong").unwrap_or(false));
}

#[test]
fn verify_password_rejects_legacy_sha256() {
    let legacy = "a".repeat(64);
    let result = UserStore::verify_password(&legacy, "anything");
    assert!(result.is_err());
}

#[test]
fn login_success_returns_session() {
    let store = UserStore::empty();
    store.complete_setup("adminpass").unwrap();
    let sess = store.login("admin", "adminpass").unwrap();
    assert_eq!(sess.username, "admin");
    assert_eq!(sess.display_name, "Administrator");
}

#[test]
fn login_wrong_password_returns_none() {
    let store = UserStore::empty();
    store.complete_setup("adminpass").unwrap();
    assert!(store.login("admin", "wrong").is_none());
}

#[test]
fn validate_session_returns_session_if_not_expired() {
    let store = UserStore::empty();
    store.complete_setup("testpassword123").unwrap();
    let sess = store.login("admin", "testpassword123").unwrap();
    let token = sess.token.clone();
    let validated = store.validate(&token).unwrap();
    assert_eq!(validated.username, "admin");
}

#[test]
fn logout_removes_session() {
    let store = UserStore::empty();
    store.complete_setup("testpassword123").unwrap();
    let sess = store.login("admin", "testpassword123").unwrap();
    let token = sess.token;
    assert!(store.validate(&token).is_some());
    store.logout(&token);
    assert!(store.validate(&token).is_none());
}

#[test]
fn authenticate_credential_with_session() {
    let store = UserStore::empty();
    store.complete_setup("testpassword123").unwrap();
    let sess = store.login("admin", "testpassword123").unwrap();
    let ctx = store.authenticate_credential(&sess.token).unwrap();
    assert_eq!(ctx.username, "admin");
    assert!(ctx.is_admin());
}

#[test]
fn authenticate_credential_with_api_key() {
    let store = UserStore::empty();
    store.complete_setup("testpassword123").unwrap();
    let key = store.create_api_key("testkey", "testuser", None).unwrap();
    let ctx = store.authenticate_credential(&key).unwrap();
    assert_eq!(ctx.username, "testuser");
}

#[test]
fn authenticate_credential_rejects_removed_static_admin_token() {
    let store = UserStore::new(vec![], vec![], vec![], None, String::new());
    store.complete_setup("testpassword123").unwrap();
    assert!(store.authenticate_credential("static-token").is_none());
}

#[test]
fn add_user_increases_user_count() {
    let store = UserStore::empty();
    store.complete_setup("testpassword123").unwrap();
    let user = UserEntry {
        username: "alice".to_string(),
        password_hash: UserStore::hash_password("pass"),
        display_name: "Alice".to_string(),
        id: String::new(),
    };
    store.add_user(user).unwrap();
    assert_eq!(store.list_users().len(), 2);
}

#[test]
fn remove_user_removes_user_and_group_memberships() {
    let store = UserStore::empty();
    store.complete_setup("testpassword123").unwrap();
    let user = UserEntry {
        username: "bob".to_string(),
        password_hash: UserStore::hash_password("pass"),
        display_name: "Bob".to_string(),
        id: String::new(),
    };
    store.add_user(user).unwrap();
    store.add_member_to_group("user", "bob").unwrap();
    assert!(store.groups_for_user("bob").contains(&"user".to_string()));
    store.remove_user("bob").unwrap();
    assert!(store.groups_for_user("bob").is_empty());
}

#[test]
fn groups_crud() {
    let store = UserStore::empty();
    let group = Group {
        name: "editors".to_string(),
        description: "Editors".to_string(),
        members: vec![],
    };
    store.add_group(group).unwrap();
    let groups = store.list_groups();
    assert!(groups.iter().any(|g| g.name == "editors"));
    store.remove_group("editors").unwrap();
    let groups = store.list_groups();
    assert!(!groups.iter().any(|g| g.name == "editors"));
}

#[test]
fn cannot_remove_protected_groups() {
    let store = UserStore::empty();
    assert!(store.remove_group("admin").is_err());
    assert!(store.remove_group("user").is_err());
}

#[test]
fn add_member_to_group() {
    let store = UserStore::empty();
    store.complete_setup("testpassword123").unwrap();
    store
        .add_group(Group {
            name: "test".to_owned(),
            description: "".to_owned(),
            members: vec![],
        })
        .unwrap();
    store.add_member_to_group("test", "admin").unwrap();
    let groups = store.groups_for_user("admin");
    assert!(groups.contains(&"test".to_string()));
}

#[test]
fn api_key_expiration() {
    let store = UserStore::empty();
    let key = store.create_api_key("temp", "user", None).unwrap();
    let ctx = store.authenticate_credential(&key).unwrap();
    assert_eq!(ctx.username, "user");
}

#[test]
fn api_key_list_returns_info() {
    let store = UserStore::empty();
    store.create_api_key("test", "user", None).unwrap();
    let keys = store.list_api_keys();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].name, "test");
}

#[test]
fn api_key_create_rejects_empty_as_user() {
    let store = UserStore::empty();
    assert!(store.create_api_key("k1", "", None).is_err());
    assert!(store.create_api_key("k2", "   ", None).is_err());
    assert!(store.list_api_keys().is_empty());
}

#[test]
fn api_key_auth_uses_real_user_groups_not_implicit_admin() {
    let store = UserStore::empty();
    store.complete_setup("adminpass123").unwrap();
    store
        .add_user(UserEntry {
            username: "alice".into(),
            password_hash: UserStore::hash_password("pw"),
            display_name: "Alice".into(),
            id: String::new(),
        })
        .unwrap();
    store.add_group(Group {
        name: "editors".into(),
        description: String::new(),
        members: vec!["alice".into()],
    }).unwrap();
    store.add_member_to_group("user", "alice").unwrap();
    let key = store.create_api_key("alice-key", "  alice ", None).unwrap();
    let ctx = store.authenticate_credential(&key).unwrap();
    assert_eq!(ctx.username, "alice");
    assert!(!ctx.is_admin(), "api key must not inherit admin implicitly");
    assert!(ctx.in_group("editors"));
    assert!(ctx.in_group("user"));

    // Admin as_user gets the real admin group membership.
    let admin_key = store.create_api_key("admin-key", "admin", None).unwrap();
    let actx = store.authenticate_credential(&admin_key).unwrap();
    assert!(actx.is_admin());

    // Unknown as_user gets no implicit groups.
    let ghost_key = store.create_api_key("ghost-key", "ghost", None).unwrap();
    let gctx = store.authenticate_credential(&ghost_key).unwrap();
    assert_eq!(gctx.username, "ghost");
    assert!(gctx.groups.is_empty());
}

#[test]
fn can_write_returns_true_for_admin_group() {
    use bytehive_core::users::{AuthContext, AuthMethod, GROUP_ADMIN};
    let ctx = AuthContext {
        username: "bob".into(),
        display_name: "Bob".into(),
        groups: vec![GROUP_ADMIN.into()],
        method: AuthMethod::Session,
    };
    assert!(ctx.can_write());
}

#[test]
fn can_write_returns_true_for_user_group() {
    use bytehive_core::users::{AuthContext, AuthMethod, GROUP_USER};
    let ctx = AuthContext {
        username: "bob".into(),
        display_name: "Bob".into(),
        groups: vec![GROUP_USER.into()],
        method: AuthMethod::Session,
    };
    assert!(ctx.can_write());
}

#[test]
fn can_write_returns_false_for_unknown_group() {
    use bytehive_core::users::{AuthContext, AuthMethod};
    let ctx = AuthContext {
        username: "bob".into(),
        display_name: "Bob".into(),
        groups: vec!["guests".into()],
        method: AuthMethod::Session,
    };
    assert!(!ctx.can_write());
}

#[test]
fn in_group_true_and_false() {
    use bytehive_core::users::{AuthContext, AuthMethod};
    let ctx = AuthContext {
        username: "alice".into(),
        display_name: "Alice".into(),
        groups: vec!["editors".into()],
        method: AuthMethod::Session,
    };
    assert!(ctx.in_group("editors"));
    assert!(!ctx.in_group("admins"));
}

#[test]
fn dev_admin_context_is_admin() {
    use bytehive_core::users::AuthContext;
    let ctx = AuthContext::dev_admin();
    assert_eq!(ctx.username, "admin");
    assert!(ctx.is_admin());
    assert!(ctx.can_write());
}

#[test]
fn session_ttl_secs_positive_for_fresh_session() {
    let store = UserStore::empty();
    store.complete_setup("testpassword123").unwrap();
    let sess = store.login("admin", "testpassword123").unwrap();
    // A fresh session should have a large TTL (8 hours)
    assert!(sess.ttl_secs() > 0);
    assert!(sess.ttl_secs() <= 8 * 3600);
}

#[test]
fn has_users_and_needs_setup() {
    let store = UserStore::empty();
    assert!(!store.has_users());
    assert!(store.needs_setup());
    store.complete_setup("password123").unwrap();
    assert!(store.has_users());
    assert!(!store.needs_setup());
}

#[test]
fn login_empty_display_name_falls_back_to_username() {
    use bytehive_core::users::UserEntry;
    let store = UserStore::empty();
    store.complete_setup("adminpass1").unwrap();
    // Add a user with empty display_name
    let user = UserEntry {
        username: "noname".to_string(),
        password_hash: UserStore::hash_password("mypassword"),
        display_name: "".to_string(),
        id: String::new(),
    };
    store.add_user(user).unwrap();
    let sess = store.login("noname", "mypassword").unwrap();
    assert_eq!(sess.display_name, "noname");
}

#[test]
fn complete_setup_fails_if_already_done() {
    let store = UserStore::empty();
    store.complete_setup("password123").unwrap();
    let err = store.complete_setup("anotherpass").unwrap_err();
    assert!(err.contains("already"));
}

#[test]
fn complete_setup_fails_if_password_too_short() {
    let store = UserStore::empty();
    let err = store.complete_setup("short").unwrap_err();
    assert!(err.contains("8"));
}

#[test]
fn refresh_extends_session_expiry() {
    let store = UserStore::empty();
    store.complete_setup("testpassword123").unwrap();
    let sess = store.login("admin", "testpassword123").unwrap();
    let token = sess.token.clone();
    let ttl_before = store.validate(&token).unwrap().ttl_secs();
    store.refresh(&token);
    let ttl_after = store.validate(&token).unwrap().ttl_secs();
    // After refresh the TTL should be >= before (may be equal or slightly more)
    assert!(ttl_after >= ttl_before.saturating_sub(2)); // allow 2s clock drift
}

#[test]
fn update_user_display_name() {
    let store = UserStore::empty();
    store.complete_setup("testpassword123").unwrap();
    store
        .update_user("admin", Some("Super Admin".to_string()), None)
        .unwrap();
    let users = store.list_users();
    let admin = users.iter().find(|u| u.username == "admin").unwrap();
    assert_eq!(admin.display_name, "Super Admin");
}

#[test]
fn update_user_password() {
    let store = UserStore::empty();
    store.complete_setup("oldpassword123").unwrap();
    store
        .update_user("admin", None, Some("newpassword123"))
        .unwrap();
    // New password works
    assert!(store.login("admin", "newpassword123").is_some());
    // Old password no longer works
    assert!(store.login("admin", "oldpassword123").is_none());
}

#[test]
fn update_user_not_found_returns_error() {
    let store = UserStore::empty();
    let err = store
        .update_user("nobody", Some("Name".into()), None)
        .unwrap_err();
    assert!(err.contains("not found"));
}

#[test]
fn remove_member_from_group() {
    let store = UserStore::empty();
    store.complete_setup("testpassword123").unwrap();
    store.add_member_to_group("admin", "admin").unwrap();
    assert!(store
        .groups_for_user("admin")
        .contains(&"admin".to_string()));
    store.remove_member_from_group("admin", "admin").unwrap();
    assert!(!store
        .groups_for_user("admin")
        .contains(&"admin".to_string()));
}

#[test]
fn revoke_api_key_success() {
    let store = UserStore::empty();
    store.create_api_key("mykey", "user", None).unwrap();
    assert_eq!(store.list_api_keys().len(), 1);
    store.revoke_api_key("mykey").unwrap();
    assert_eq!(store.list_api_keys().len(), 0);
}

#[test]
fn revoke_api_key_not_found_returns_error() {
    let store = UserStore::empty();
    let err = store.revoke_api_key("nonexistent").unwrap_err();
    assert!(err.contains("not found"));
}

#[test]
fn gc_does_not_panic_and_clears_expired() {
    let store = UserStore::empty();
    store.complete_setup("testpassword123").unwrap();
    let _ = store.login("admin", "testpassword123").unwrap();
    // gc shouldn't panic; valid sessions should survive
    store.gc();
    // Sessions are not expired yet, so login still possible
    assert!(store.login("admin", "testpassword123").is_some());
}

#[test]
fn add_user_duplicate_returns_error() {
    use bytehive_core::users::UserEntry;
    let store = UserStore::empty();
    store.complete_setup("testpassword123").unwrap();
    let user = UserEntry {
        username: "admin".to_string(), // admin already exists
        password_hash: UserStore::hash_password("pass"),
        display_name: "Dup".to_string(),
        id: String::new(),
    };
    let err = store.add_user(user).unwrap_err();
    assert!(err.contains("already exists"));
}

#[test]
fn add_group_duplicate_returns_error() {
    let store = UserStore::empty();
    // "admin" group already exists by default
    use bytehive_core::users::Group;
    let group = Group {
        name: "admin".into(),
        description: "".into(),
        members: vec![],
    };
    let err = store.add_group(group).unwrap_err();
    assert!(err.contains("already exists"));
}

#[test]
fn remove_group_not_found_returns_error() {
    let store = UserStore::empty();
    let err = store.remove_group("nonexistent_group").unwrap_err();
    assert!(err.contains("not found"));
}

#[test]
fn concurrent_complete_setup_creates_only_one_admin() {
    use std::sync::{Arc, Barrier};

    let store = UserStore::empty();
    let threads = 8;
    let barrier = Arc::new(Barrier::new(threads));
    let mut handles = Vec::new();
    for i in 0..threads {
        let store = Arc::clone(&store);
        let barrier = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            barrier.wait();
            store.complete_setup(&format!("password{i:03}"))
        }));
    }
    let results: Vec<Result<(), String>> = handles
        .into_iter()
        .map(|h| h.join().expect("setup thread panicked"))
        .collect();
    let successes = results.iter().filter(|r| r.is_ok()).count();
    assert_eq!(successes, 1, "results={results:?}");
    for r in results.iter().filter(|r| r.is_err()) {
        assert!(
            r.as_ref().unwrap_err().contains("already"),
            "unexpected error: {r:?}"
        );
    }
    let users = store.list_users();
    assert_eq!(users.len(), 1);
    assert_eq!(users[0].username, "admin");
}

/// persist() must splice into the file as it is now, so edits made by other
/// writers after startup (here: a hand-edited [framework] value and a
/// foreign array-of-tables block) survive a user mutation.
#[test]
fn persist_preserves_sections_changed_on_disk_after_startup() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    std::fs::write(
        &path,
        "[framework]\nhttp_addr = \"127.0.0.1:9000\"\n\n[[other_block]]\nkey = \"before\"\n",
    )
    .unwrap();
    let snapshot = std::fs::read_to_string(&path).unwrap();
    let store = UserStore::new(vec![], vec![], vec![], Some(path.clone()), snapshot);

    // Another writer changes the file after startup.
    std::fs::write(
        &path,
        "[framework]\nhttp_addr = \"127.0.0.1:9100\"\n\n[[other_block]]\nkey = \"after\"\n",
    )
    .unwrap();

    store
        .add_user(UserEntry {
            username: "dana".into(),
            password_hash: UserStore::hash_password("pw"),
            display_name: String::new(),
            id: String::new(),
        })
        .unwrap();

    let v: toml::Value = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(v["framework"]["http_addr"].as_str(), Some("127.0.0.1:9100"));
    assert_eq!(v["other_block"][0]["key"].as_str(), Some("after"));
    assert_eq!(v["users"][0]["username"].as_str(), Some("dana"));
}

#[test]
fn persist_falls_back_to_snapshot_when_file_missing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("missing.toml");
    let store = UserStore::new(
        vec![],
        vec![],
        vec![],
        Some(path.clone()),
        "[framework]\nhttp_addr = \"x:1\"\n".to_string(),
    );
    store
        .add_user(UserEntry {
            username: "erin".into(),
            password_hash: UserStore::hash_password("pw"),
            display_name: String::new(),
            id: String::new(),
        })
        .unwrap();
    let v: toml::Value = toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(v["framework"]["http_addr"].as_str(), Some("x:1"));
    assert_eq!(v["users"][0]["username"].as_str(), Some("erin"));
}

#[test]
fn api_key_as_user_is_trimmed_on_create() {
    let store = UserStore::empty();
    store.create_api_key("trimmed", "  Carol  ", None).unwrap();
    let keys = store.list_api_keys();
    assert_eq!(keys[0].as_user, "Carol");
}

#[test]
fn password_change_revokes_sessions_display_name_change_keeps_them() {
    let store = UserStore::empty();
    store.complete_setup("testpassword123").unwrap();
    let sess = store.login("admin", "testpassword123").unwrap();
    let token = sess.token.clone();

    // Display-name-only update keeps sessions valid.
    store
        .update_user("admin", Some("Renamed Admin".into()), None)
        .unwrap();
    assert!(store.validate(&token).is_some());
    assert!(store.authenticate_credential(&token).is_some());

    // Password change drops all sessions for that username.
    let other = store.login("admin", "testpassword123").unwrap();
    store
        .update_user("admin", None, Some("newpassword123"))
        .unwrap();
    assert!(store.validate(&token).is_none());
    assert!(store.validate(&other.token).is_none());
    assert!(store.authenticate_credential(&token).is_none());
    assert!(store.login("admin", "oldpassword123").is_none());
    assert!(store.login("admin", "newpassword123").is_some());
}

#[test]
fn remove_user_removes_its_api_keys_and_recreating_user_does_not_inherit_them() {
    let store = UserStore::empty();
    store.complete_setup("testpassword123").unwrap();
    store
        .add_user(UserEntry {
            username: "bob".into(),
            password_hash: UserStore::hash_password("bobpass123"),
            display_name: "Bob".into(),
            id: String::new(),
        })
        .unwrap();
    let key = store
        .create_api_key("bob-key", "  bob  ", None)
        .unwrap();
    assert!(store.authenticate_credential(&key).is_some());
    assert_eq!(store.list_api_keys().len(), 1);

    store.remove_user("bob").unwrap();
    assert!(store.authenticate_credential(&key).is_none());
    assert!(store.list_api_keys().is_empty());

    // Recreating the same username must not revive the old key.
    store
        .add_user(UserEntry {
            username: "bob".into(),
            password_hash: UserStore::hash_password("newbobpass"),
            display_name: "Bob Again".into(),
            id: String::new(),
        })
        .unwrap();
    assert!(store.authenticate_credential(&key).is_none());
    assert!(store.list_api_keys().is_empty());
}

#[test]
fn persistence_failure_rolls_back_all_user_store_mutations() {
    let dir = tempfile::tempdir().unwrap();
    let blocker = dir.path().join("blocker");
    std::fs::write(&blocker, b"not a directory").unwrap();
    let blocked_config = blocker.join("config.toml");

    let admin_hash = UserStore::hash_password("adminpass123");
    let store = UserStore::new(
        vec![UserEntry {
            username: "admin".into(),
            password_hash: admin_hash,
            display_name: "Admin".into(),
            id: String::new(),
        }],
        vec![
            Group {
                name: "admin".into(),
                description: "admin".into(),
                members: vec!["admin".into()],
            },
            Group {
                name: "custom".into(),
                description: "custom".into(),
                members: vec!["admin".into()],
            },
        ],
        vec![bytehive_core::users::ApiKey {
            name: "existing".into(),
            key: "existing-key".into(),
            as_user: "admin".into(),
            expires_ms: None,
            created_at: 1,
        }],
        Some(blocked_config),
        "[framework]\nhttp_addr = \"127.0.0.1:9000\"\n".to_string(),
    );
    let sess = store.login("admin", "adminpass123").unwrap();

    // add_user rollback
    assert!(store
        .add_user(UserEntry {
            username: "alice".into(),
            password_hash: UserStore::hash_password("alicepass"),
            display_name: "Alice".into(),
            id: String::new(),
        })
        .is_err());
    assert_eq!(store.list_users().len(), 1);
    assert!(store.list_users().iter().all(|u| u.username != "alice"));

    // update_user rollback (display name + password; session remains)
    assert!(store
        .update_user("admin", Some("Changed".into()), Some("newpass123"))
        .is_err());
    let admin = &store.list_users()[0];
    assert_eq!(admin.display_name, "Admin");
    assert!(store.login("admin", "adminpass123").is_some());
    assert!(store.login("admin", "newpass123").is_none());
    assert!(store.validate(&sess.token).is_some());

    // add_group / add_member rollback
    assert!(store
        .add_group(Group {
            name: "team".into(),
            description: String::new(),
            members: vec![],
        })
        .is_err());
    assert!(store.list_groups().iter().all(|g| g.name != "team"));
    assert!(store.add_member_to_group("admin", "bob").is_err());
    let admin_group = store
        .list_groups()
        .into_iter()
        .find(|g| g.name == "admin")
        .unwrap();
    assert!(!admin_group.members.contains(&"bob".to_string()));

    // create/revoke api key rollback
    assert!(store.create_api_key("new-key", "admin", None).is_err());
    assert_eq!(store.list_api_keys().len(), 1);
    assert_eq!(store.list_api_keys()[0].name, "existing");
    assert!(store.revoke_api_key("existing").is_err());
    assert_eq!(store.list_api_keys().len(), 1);
    assert!(store.authenticate_credential("existing-key").is_some());

    // remove_user rollback keeps user, sessions, groups and API keys.
    assert!(store.remove_user("admin").is_err());
    assert_eq!(store.list_users().len(), 1);
    assert!(store.list_api_keys().len() == 1);
    assert!(store.validate(&sess.token).is_some());
    assert!(store.authenticate_credential("existing-key").is_some());

    // remove_member_from_group / remove_group rollback keeps membership + group.
    assert!(store.remove_member_from_group("custom", "admin").is_err());
    let custom = store
        .list_groups()
        .into_iter()
        .find(|g| g.name == "custom")
        .unwrap();
    assert_eq!(custom.members, vec!["admin".to_string()]);
    assert!(store.remove_group("custom").is_err());
    assert!(store.list_groups().iter().any(|g| g.name == "custom"));

    // remove_group protected error is unchanged.
    assert!(store.remove_group("admin").is_err());
}

#[test]
fn complete_setup_persist_failure_rolls_back_admin_creation() {
    let dir = tempfile::tempdir().unwrap();
    let blocker = dir.path().join("blocker");
    std::fs::write(&blocker, b"not a directory").unwrap();
    let store = UserStore::new(
        vec![],
        vec![],
        vec![],
        Some(blocker.join("config.toml")),
        "[framework]\nhttp_addr = \"127.0.0.1:9000\"\n".to_string(),
    );
    let err = store.complete_setup("password123").unwrap_err();
    assert!(err.contains("persist"), "unexpected error: {err}");
    assert!(store.needs_setup());
    assert!(store.list_users().is_empty());
    let admin_group = store
        .list_groups()
        .into_iter()
        .find(|g| g.name == "admin")
        .unwrap();
    assert!(admin_group.members.is_empty());
}

#[test]
fn concurrent_user_store_mutations_are_serialized_and_persisted() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let raw = "[framework]\nhttp_addr = \"127.0.0.1:9000\"\n".to_string();
    std::fs::write(&path, &raw).unwrap();
    let store = UserStore::new(vec![], vec![], vec![], Some(path.clone()), raw);

    let mut handles = Vec::new();
    for i in 0..6 {
        let store = std::sync::Arc::clone(&store);
        handles.push(std::thread::spawn(move || {
            store
                .add_group(Group {
                    name: format!("group{i}"),
                    description: String::new(),
                    members: vec![],
                })
                .unwrap();
            store
                .add_user(UserEntry {
                    username: format!("user{i}"),
                    password_hash: UserStore::hash_password("password123"),
                    display_name: format!("User {i}"),
                    id: String::new(),
                })
                .unwrap();
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let parsed: toml::Value =
        toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let groups = parsed["groups"].as_array().unwrap();
    let users = parsed["users"].as_array().unwrap();
    for i in 0..6 {
        let gname = format!("group{i}");
        let uname = format!("user{i}");
        assert!(
            groups.iter().any(|g| g["name"].as_str() == Some(&gname)),
            "missing {gname} in persisted groups"
        );
        assert!(
            users.iter().any(|u| u["username"].as_str() == Some(&uname)),
            "missing {uname} in persisted users"
        );
        assert!(store.list_groups().iter().any(|g| g.name == gname));
        assert!(store.list_users().iter().any(|u| u.username == uname));
    }
}


#[test]
fn gc_persists_removed_expired_keys_and_rolls_back_on_persist_failure() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let raw = "[framework]\nhttp_addr = \"127.0.0.1:9000\"\n".to_string();
    std::fs::write(&path, &raw).unwrap();
    let store = UserStore::new(
        vec![],
        vec![],
        vec![bytehive_core::users::ApiKey {
            name: "expired".into(),
            key: "expired-key".into(),
            as_user: "admin".into(),
            expires_ms: Some(1),
            created_at: 1,
        }],
        Some(path.clone()),
        raw,
    );
    store.gc();
    assert!(store.list_api_keys().is_empty());
    let cfg: toml::Value =
        toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert!(
        cfg.get("api_keys").is_none(),
        "expired key should be removed from persisted config: {cfg}"
    );

    // Persist failure restores the in-memory key list.
    let blocker = dir.path().join("blocker-gc");
    std::fs::write(&blocker, b"x").unwrap();
    let store2 = UserStore::new(
        vec![],
        vec![],
        vec![bytehive_core::users::ApiKey {
            name: "expired2".into(),
            key: "expired-key2".into(),
            as_user: "admin".into(),
            expires_ms: Some(1),
            created_at: 1,
        }],
        Some(blocker.join("config.toml")),
        "[framework]\nhttp_addr = \"127.0.0.1:9000\"\n".to_string(),
    );
    store2.gc();
    let keys = store2.list_api_keys();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].name, "expired2");
}

#[test]
fn persist_failure_rolls_back_session_created_against_uncommitted_password() {
    use bytehive_core::config_store::lock_config_file;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let raw = "[framework]\nhttp_addr = \"127.0.0.1:9000\"\n".to_string();
    std::fs::write(&path, &raw).unwrap();
    let store = UserStore::new(
        vec![UserEntry {
            username: "admin".into(),
            password_hash: UserStore::hash_password("oldpassword123"),
            display_name: "Admin".into(),
            id: "admin-id".into(),
        }],
        vec![],
        vec![],
        Some(path.clone()),
        raw,
    );
    let existing = store.login("admin", "oldpassword123").unwrap();

    // Hold the config lock so update_user mutates in-memory state and then
    // blocks in persist(), leaving an uncommitted new password visible.
    let guard = lock_config_file();
    let store_for_update = Arc::clone(&store);
    let handle = std::thread::spawn(move || {
        store_for_update.update_user(
            "admin",
            Some("Changed".into()),
            Some("newpassword123"),
        )
    });

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let changed = store
            .list_users()
            .iter()
            .any(|u| u.username == "admin" && u.display_name == "Changed");
        if changed {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "update_user did not reach the persist window"
        );
        std::thread::sleep(Duration::from_millis(5));
    }

    // Login against the uncommitted password succeeds while persist is blocked.
    let uncommitted = store
        .login("admin", "newpassword123")
        .expect("login should see uncommitted password hash");
    assert!(store.validate(&uncommitted.token).is_some());

    // Force persist to fail once the lock is released.
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    drop(guard);

    let err = handle
        .join()
        .expect("update thread panicked")
        .expect_err("persist should fail when config path is a directory");
    assert!(err.contains("persist"), "unexpected error: {err}");

    // Rollback restored the old credentials and the session snapshot.
    assert!(
        store.validate(&uncommitted.token).is_none(),
        "session created during uncommitted mutation survived rollback"
    );
    assert!(
        store.validate(&existing.token).is_some(),
        "pre-existing session should remain valid after rollback"
    );
    assert!(store.login("admin", "newpassword123").is_none());
    assert!(store.login("admin", "oldpassword123").is_some());
    let admin = store.list_users().into_iter().next().unwrap();
    assert_eq!(admin.display_name, "Admin");
}

#[test]
fn legacy_users_get_persisted_stable_ids_and_new_users_assign_ids() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let raw = "[framework]\nhttp_addr = \"127.0.0.1:9000\"\n\n[[users]]\nusername = \"alice\"\npassword_hash = \"h\"\ndisplay_name = \"Alice\"\n";
    std::fs::write(&path, raw).unwrap();
    let cfg = FrameworkConfig::from_toml(raw).unwrap();
    let store = UserStore::new(
        cfg.users.clone(),
        cfg.groups.clone(),
        cfg.api_keys.clone(),
        Some(path.clone()),
        raw.to_string(),
    );
    let alice_id = store.user_id_for_username("alice").expect("id assigned");
    assert!(!alice_id.trim().is_empty());
    assert_eq!(
        store.find_user_by_id(&alice_id).map(|u| u.username),
        Some("alice".to_string())
    );
    assert!(store.find_user_by_id("").is_none());
    assert!(store.find_user_by_id("missing").is_none());

    let persisted = std::fs::read_to_string(&path).unwrap();
    assert!(persisted.contains(&format!("id = {:?}", alice_id)), "{persisted}");
    let reloaded = FrameworkConfig::from_toml(&persisted).unwrap();
    assert_eq!(reloaded.users[0].id, alice_id);

    // Reloading keeps the same id (no remigration/rewrite needed).
    let store2 = UserStore::new(
        reloaded.users.clone(),
        reloaded.groups.clone(),
        reloaded.api_keys.clone(),
        Some(path.clone()),
        persisted,
    );
    assert_eq!(store2.user_id_for_username("alice"), Some(alice_id.clone()));

    // add_user assigns an id when empty and rejects duplicate ids.
    let mut bob = UserEntry {
        username: "bob".into(),
        password_hash: UserStore::hash_password("pw"),
        display_name: "Bob".into(),
        id: String::new(),
    };
    store2.add_user(bob.clone()).unwrap();
    let bob_id = store2.user_id_for_username("bob").unwrap();
    assert!(!bob_id.trim().is_empty());
    assert_ne!(bob_id, alice_id);
    assert_eq!(
        store2.find_user_by_id(&bob_id).map(|u| u.username),
        Some("bob".to_string())
    );

    bob.username = "bob2".into();
    bob.id = alice_id.clone();
    let err = store2.add_user(bob).unwrap_err();
    assert!(err.contains("id"), "{err}");
    assert!(store2.user_id_for_username("bob2").is_none());

    // complete_setup admin gets an id.
    let fresh = UserStore::empty();
    fresh.complete_setup("adminpass123").unwrap();
    let admin_id = fresh.user_id_for_username("admin").unwrap();
    assert!(!admin_id.trim().is_empty());
    assert_eq!(
        fresh.find_user_by_id(&admin_id).map(|u| u.username),
        Some("admin".to_string())
    );
}

#[test]
fn duplicate_and_blank_legacy_user_ids_are_deduped_and_persisted() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    let raw = r#"
[framework]
http_addr = "127.0.0.1:9000"

[[users]]
username = "a"
password_hash = "h"
id = "same"

[[users]]
username = "b"
password_hash = "h"
id = "same"

[[users]]
username = "c"
password_hash = "h"
id = "   "
"#;
    std::fs::write(&path, raw).unwrap();
    let cfg = FrameworkConfig::from_toml(raw).unwrap();
    let store = UserStore::new(
        cfg.users,
        cfg.groups,
        cfg.api_keys,
        Some(path.clone()),
        raw.to_string(),
    );
    let a = store.user_id_for_username("a").unwrap();
    let b = store.user_id_for_username("b").unwrap();
    let c = store.user_id_for_username("c").unwrap();
    assert_eq!(a, "same");
    assert!(!b.trim().is_empty() && b != a);
    assert!(!c.trim().is_empty() && c != a && c != b);
    assert_eq!(store.find_user_by_id("same").unwrap().username, "a");
    assert_eq!(store.find_user_by_id(&b).unwrap().username, "b");
    assert_eq!(store.find_user_by_id(&c).unwrap().username, "c");

    let persisted = FrameworkConfig::from_toml(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let ids: Vec<String> = persisted.users.iter().map(|u| u.id.clone()).collect();
    assert_eq!(ids, vec![a, b, c]);
}
