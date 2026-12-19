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
