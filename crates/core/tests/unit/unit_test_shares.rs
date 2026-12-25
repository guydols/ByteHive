use super::*;
use crate::users::{AuthContext, AuthMethod, GROUP_ADMIN};

fn auth(username: &str, groups: &[&str]) -> AuthContext {
    AuthContext {
        username: username.into(),
        display_name: username.into(),
        groups: groups.iter().map(|g| g.to_string()).collect(),
        method: AuthMethod::DevMode,
    }
}

fn store_with(grants: Vec<GrantDef>) -> Arc<ShareStore> {
    let cfg = FrameworkConfig {
        shares: vec![ShareDef {
            id: "s1".into(),
            name: "Docs".into(),
            path: "/tmp/docs".into(),
            owner: "owner".into(),
        }],
        grants,
        ..Default::default()
    };
    ShareStore::from_config(&cfg, None)
}

fn grant(pt: &str, principal: &str, role: &str, prefix: &str) -> GrantDef {
    GrantDef {
        share_id: "s1".into(),
        principal_type: pt.into(),
        principal: principal.into(),
        role: role.into(),
        prefix: prefix.into(),
    }
}

#[test]
fn role_ordering_parse_display() {
    assert!(Role::None < Role::Viewer);
    assert!(Role::Viewer < Role::Editor);
    assert_eq!("Viewer".parse::<Role>().unwrap(), Role::Viewer);
    assert_eq!(Role::Editor.to_string(), "editor");
    assert_eq!(serde_json::to_string(&Role::None).unwrap(), "\"none\"");
}

#[test]
fn role_at_prefix_longest_and_principal_precedence() {
    let s = store_with(vec![
        grant("group", "family", "viewer", ""),
        grant("user", "alice", "editor", "team"),
        grant("group", "family", "editor", "team/sub"),
        grant("user", "alice", "none", "team/secret"),
    ]);
    let alice = auth("alice", &["family"]);
    let bob = auth("bob", &["family"]);
    let p = |x: &str| RelPath::parse(x).unwrap();
    // Longest prefix wins.
    assert_eq!(s.role_at(&alice, "s1", &p("other/x")), Role::Viewer);
    assert_eq!(s.role_at(&alice, "s1", &p("team/x")), Role::Editor);
    // Group grant deeper than user grant wins (longest prefix first).
    assert_eq!(s.role_at(&alice, "s1", &p("team/sub/x")), Role::Editor);
    // Direct user grant beats group at same level (explicit deny).
    assert_eq!(s.role_at(&alice, "s1", &p("team/secret/x")), Role::None);
    // Component boundary: "teammate" is not under "team".
    assert_eq!(s.role_at(&alice, "s1", &p("teammate/x")), Role::Viewer);
    // Bob only has group grants.
    assert_eq!(s.role_at(&bob, "s1", &p("other")), Role::Viewer);
    assert_eq!(s.role_at(&bob, "s1", &p("team/secret/x")), Role::Viewer);
}

#[test]
fn role_at_admin_and_owner_are_uncuttable_editor() {
    let s = store_with(vec![
        grant("user", "admin", "none", ""),
        grant("user", "owner", "none", ""),
    ]);
    let admin = auth("admin", &[GROUP_ADMIN]);
    let owner = auth("owner", &[]);
    let loner = auth("loner", &[]);
    let p = RelPath::parse("a/b").unwrap();
    assert_eq!(s.role_at(&admin, "s1", &p), Role::Editor);
    assert_eq!(s.role_at(&owner, "s1", &p), Role::Editor);
    assert_eq!(s.role_at(&loner, "s1", &p), Role::None);
    assert_eq!(s.role_at(&loner, "nope", &p), Role::None);
}

#[test]
fn role_at_groups_max_and_none_lowest() {
    let s = store_with(vec![
        grant("group", "g1", "none", "a"),
        grant("group", "g2", "viewer", "a"),
        grant("group", "g3", "editor", "a"),
    ]);
    let u = auth("u", &["g1", "g2"]);
    let p = RelPath::parse("a/x").unwrap();
    assert_eq!(s.role_at(&u, "s1", &p), Role::Viewer);
    let u2 = auth("u", &["g1"]);
    assert_eq!(s.role_at(&u2, "s1", &p), Role::None);
    let u3 = auth("u", &["g1", "g3"]);
    assert_eq!(s.role_at(&u3, "s1", &p), Role::Editor);
}

#[test]
fn regions_for_combines_and_orders() {
    let s = store_with(vec![
        grant("group", "g", "editor", ""),
        grant("user", "u", "viewer", "sub"),
        grant("group", "g", "viewer", "deep/nested"),
    ]);
    let u = auth("u", &["g"]);
    let regions = s.regions_for(&u, "s1");
    assert_eq!(
        regions,
        vec![
            ("deep/nested".to_string(), Role::Viewer),
            ("sub".to_string(), Role::Viewer),
            ("".to_string(), Role::Editor),
        ]
    );
    let admin = auth("admin", &[GROUP_ADMIN]);
    assert_eq!(
        s.regions_for(&admin, "s1"),
        vec![(String::new(), Role::Editor)]
    );
}

#[test]
fn descendant_below_editor_detection() {
    let s = store_with(vec![
        grant("user", "e", "editor", ""),
        grant("user", "v", "viewer", "dir/sub"),
        grant("group", "g", "none", "dir/gdeny"),
        grant("user", "other", "viewer", "dir/ignored"),
    ]);
    let e = auth("e", &["g"]);
    let p = |x: &str| RelPath::parse(x).unwrap();
    assert!(s.has_descendant_below_editor(&e, "s1", &p("dir")));
    assert!(!s.has_descendant_below_editor(&e, "s1", &p("dir/sub")));
    assert!(!s.has_descendant_below_editor(&e, "s1", &p("dir/ignored")));
    assert!(!s.has_descendant_below_editor(&auth("e", &[]), "s1", &p("dir")));
}

#[test]
fn normalize_prefix_rejects_unsafe() {
    assert_eq!(normalize_prefix("").unwrap(), "");
    assert_eq!(normalize_prefix(" team/ ").unwrap(), "team");
    assert_eq!(normalize_prefix("team//sub/").unwrap(), "team/sub");
    assert!(normalize_prefix("/abs").is_err());
    assert!(normalize_prefix("a/../b").is_err());
    assert!(normalize_prefix("..").is_err());
    assert_eq!(normalize_prefix("a/./b").unwrap(), "a/b");
    assert!(normalize_prefix(".bh_filesync").is_err());
    assert!(normalize_prefix("a/.bh_filesync/x").is_err());
    assert!(normalize_prefix("a\nb").is_err());
}

#[test]
fn validate_share_name_rules() {
    assert_eq!(validate_share_name("  Docs  ").unwrap(), "Docs");
    assert!(validate_share_name("").is_err());
    assert!(validate_share_name("a/b").is_err());
    assert!(validate_share_name("a\\b").is_err());
    assert!(validate_share_name(".hidden").is_err());
    assert!(validate_share_name("a..b").is_err());
    assert!(validate_share_name("bad\nname").is_err());
    assert!(validate_share_name(&"x".repeat(65)).is_err());
}

fn grant_on(share: &str, pt: &str, principal: &str, role: &str, prefix: &str) -> GrantDef {
    GrantDef {
        share_id: share.into(),
        principal_type: pt.into(),
        principal: principal.into(),
        role: role.into(),
        prefix: prefix.into(),
    }
}

fn two_share_store(grants: Vec<GrantDef>) -> Arc<ShareStore> {
    let cfg = FrameworkConfig {
        shares: vec![
            ShareDef {
                id: "s1".into(),
                name: "One".into(),
                path: "/tmp/one".into(),
                owner: "owner".into(),
            },
            ShareDef {
                id: "s2".into(),
                name: "Two".into(),
                path: "/tmp/two".into(),
                owner: "owner".into(),
            },
        ],
        grants,
        ..Default::default()
    };
    ShareStore::from_config(&cfg, None)
}

#[test]
fn rename_prefixes_moves_exact_and_descendants_with_component_boundary() {
    let s = two_share_store(vec![
        grant("user", "alice", "editor", "foo"),
        grant("group", "g", "viewer", "foo/bar"),
        grant("user", "bob", "viewer", "foobar"),
        grant("group", "root", "viewer", ""),
        grant_on("s2", "user", "alice", "editor", "foo"),
    ]);
    let report = s.rename_prefixes("s1", " foo/ ", "baz/").unwrap();
    assert_eq!(report, GrantChangeReport { moved: 2, merged: 0 });

    let s1_grants = s.grants_for_share("s1");
    assert!(s1_grants
        .iter()
        .any(|g| g.principal == "alice" && g.prefix == "baz" && g.role == "editor"));
    assert!(s1_grants
        .iter()
        .any(|g| g.principal == "g" && g.prefix == "baz/bar" && g.role == "viewer"));
    assert!(s1_grants.iter().any(|g| g.principal == "bob" && g.prefix == "foobar"));
    assert!(s1_grants.iter().any(|g| g.principal == "root" && g.prefix.is_empty()));

    // Other shares are untouched.
    let s2_grants = s.grants_for_share("s2");
    assert_eq!(s2_grants.len(), 1);
    assert_eq!(s2_grants[0].prefix, "foo");

    // Ancestor grants are untouched when renaming a nested prefix.
    let s = store_with(vec![
        grant("user", "parent", "viewer", "parent"),
        grant("user", "child", "editor", "parent/child"),
        grant("user", "deep", "viewer", "parent/child/grand"),
    ]);
    let report = s.rename_prefixes("s1", "parent/child", "moved").unwrap();
    assert_eq!(report, GrantChangeReport { moved: 2, merged: 0 });
    let grants = s.grants_for_share("s1");
    assert!(grants.iter().any(|g| g.principal == "parent" && g.prefix == "parent"));
    assert!(grants.iter().any(|g| g.principal == "child" && g.prefix == "moved"));
    assert!(grants.iter().any(|g| g.principal == "deep" && g.prefix == "moved/grand"));
    assert!(!grants.iter().any(|g| g.prefix.starts_with("parent/child")));
}

#[test]
fn rename_prefixes_merges_collisions_with_stronger_role() {
    let s = store_with(vec![
        grant("user", "alice", "viewer", "old"),
        grant("user", "alice", "editor", "new"),
        grant("user", "alice", "none", "old/sub"),
        grant("group", "g", "editor", "old/g"),
        grant("user", "bob", "viewer", "new2"),
        grant("user", "bob", "editor", "old2"),
    ]);
    let report = s.rename_prefixes("s1", "old", "new").unwrap();
    // old -> new merges into existing alice/new; old/sub and old/g move.
    assert_eq!(report.merged, 1);
    assert_eq!(report.moved, 3);

    let grants = s.grants_for_share("s1");
    let alice_at_new: Vec<&GrantDef> = grants
        .iter()
        .filter(|g| g.principal == "alice" && g.prefix == "new")
        .collect();
    assert_eq!(alice_at_new.len(), 1);
    assert_eq!(alice_at_new[0].role, "editor");
    assert!(grants.iter().any(|g| g.principal == "alice" && g.prefix == "new/sub" && g.role == "none"));
    assert!(grants.iter().any(|g| g.principal == "g" && g.prefix == "new/g" && g.role == "editor"));
    // Component boundary: "new2"/"old2" untouched.
    assert!(grants.iter().any(|g| g.principal == "bob" && g.prefix == "new2"));
    assert!(grants.iter().any(|g| g.principal == "bob" && g.prefix == "old2"));
    assert!(!grants.iter().any(|g| g.prefix == "old" || g.prefix == "old/sub" || g.prefix == "old/g"));

    // Moving an editor onto an existing viewer upgrades the existing role.
    let s2 = store_with(vec![
        grant("user", "carol", "viewer", "dest"),
        grant("user", "carol", "editor", "src"),
    ]);
    let report = s2.rename_prefixes("s1", "src", "dest").unwrap();
    assert_eq!(report, GrantChangeReport { moved: 1, merged: 1 });
    let grants = s2.grants_for_share("s1");
    let carol: Vec<&GrantDef> = grants.iter().filter(|g| g.principal == "carol").collect();
    assert_eq!(carol.len(), 1);
    assert_eq!(carol[0].prefix, "dest");
    assert_eq!(carol[0].role, "editor");
}

#[test]
fn rename_prefixes_validation_noop_and_persist_failure() {
    let s = store_with(vec![grant("user", "alice", "editor", "old")]);
    assert_eq!(
        s.rename_prefixes("s1", "old", "old/").unwrap(),
        GrantChangeReport::default()
    );
    assert_eq!(
        s.rename_prefixes("s1", "missing", "new").unwrap(),
        GrantChangeReport::default()
    );
    assert!(matches!(
        s.rename_prefixes("s1", "../escape", "new"),
        Err(ShareError::Invalid(_))
    ));
    assert!(matches!(
        s.rename_prefixes("missing", "old", "new"),
        Err(ShareError::NotFound(_))
    ));

    let dir = tempfile::tempdir().unwrap();
    let blocker = dir.path().join("blocker");
    std::fs::write(&blocker, b"file").unwrap();
    let cfg = FrameworkConfig {
        shares: vec![ShareDef {
            id: "s1".into(),
            name: "Docs".into(),
            path: "/tmp/docs".into(),
            owner: "owner".into(),
        }],
        grants: vec![grant("user", "alice", "editor", "old")],
        ..Default::default()
    };
    let store = ShareStore::from_config(&cfg, Some(blocker.join("config.toml")));
    let before = store.grants_for_share("s1");
    let err = store.rename_prefixes("s1", "old", "new").unwrap_err();
    assert!(matches!(err, ShareError::Persist(_)), "{err:?}");
    assert_eq!(store.grants_for_share("s1"), before);
}

#[test]
fn revoke_prefixes_removes_exact_descendants_and_respects_boundaries() {
    let s = two_share_store(vec![
        grant("user", "alice", "editor", "old"),
        grant("user", "bob", "viewer", "old/sub"),
        grant("user", "carol", "viewer", "old2"),
        grant("user", "dave", "viewer", ""),
        grant("user", "frank", "viewer", "parent"),
        grant("user", "gina", "editor", "parent/child"),
        grant("user", "henry", "viewer", "parent/child/x"),
        grant_on("s2", "user", "alice", "editor", "old"),
    ]);

    // No-op cases.
    assert_eq!(s.revoke_prefixes("s1", &[]).unwrap(), 0);
    assert_eq!(s.revoke_prefixes("s1", &["missing".into()]).unwrap(), 0);
    assert!(matches!(
        s.revoke_prefixes("s1", &["../bad".into()]),
        Err(ShareError::Invalid(_))
    ));
    assert!(matches!(
        s.revoke_prefixes("missing", &["old".into()]),
        Err(ShareError::NotFound(_))
    ));

    assert_eq!(s.revoke_prefixes("s1", &[" old/ ".into()]).unwrap(), 2);
    let grants = s.grants_for_share("s1");
    assert!(!grants.iter().any(|g| g.principal == "alice"));
    assert!(!grants.iter().any(|g| g.principal == "bob"));
    assert!(grants.iter().any(|g| g.principal == "carol" && g.prefix == "old2"));
    assert!(grants.iter().any(|g| g.principal == "dave" && g.prefix.is_empty()));
    assert_eq!(s.grants_for_share("s2").len(), 1);
    assert_eq!(s.revoke_prefixes("s1", &["old".into()]).unwrap(), 0);

    // Ancestors and siblings above the revoked prefix stay; descendants go.
    assert_eq!(
        s.revoke_prefixes("s1", &["parent/child".into()]).unwrap(),
        2
    );
    let grants = s.grants_for_share("s1");
    assert!(grants.iter().any(|g| g.principal == "frank" && g.prefix == "parent"));
    assert!(!grants.iter().any(|g| g.principal == "gina"));
    assert!(!grants.iter().any(|g| g.principal == "henry"));

    // Empty root prefix revokes all remaining grants for that share.
    assert_eq!(s.revoke_prefixes("s1", &[String::new()]).unwrap(), grants.len());
    assert!(s.grants_for_share("s1").is_empty());
    assert_eq!(s.grants_for_share("s2").len(), 1);
}

#[test]
fn revoke_prefixes_persist_failure_leaves_grants_unchanged() {
    let dir = tempfile::tempdir().unwrap();
    let blocker = dir.path().join("blocker");
    std::fs::write(&blocker, b"file").unwrap();
    let cfg = FrameworkConfig {
        shares: vec![ShareDef {
            id: "s1".into(),
            name: "Docs".into(),
            path: "/tmp/docs".into(),
            owner: "owner".into(),
        }],
        grants: vec![
            grant("user", "alice", "editor", "old"),
            grant("user", "bob", "viewer", "old/sub"),
        ],
        ..Default::default()
    };
    let store = ShareStore::from_config(&cfg, Some(blocker.join("config.toml")));
    let before = store.grants_for_share("s1");
    let err = store.revoke_prefixes("s1", &["old".into()]).unwrap_err();
    assert!(matches!(err, ShareError::Persist(_)), "{err:?}");
    assert_eq!(store.grants_for_share("s1"), before);
}
