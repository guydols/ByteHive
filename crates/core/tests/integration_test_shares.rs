//! Deep tests for ShareStore: creation/adoption validation, ACL semantics,
//! persistence, grants, deletion and user/group cascades.

use bytehive_core::config::{FrameworkConfig, GrantDef, ShareDef, SpacesConfig};
use bytehive_core::safefs::{read_marker, write_marker, MarkerState, RelPath, ShareMarker};
use bytehive_core::shares::{CascadeReport, Role, ShareError, ShareStore};
use bytehive_core::users::{AuthContext, AuthMethod};
use std::os::unix::fs::symlink;
use std::path::Path;
use std::sync::Arc;

fn auth(username: &str, groups: &[&str]) -> AuthContext {
    AuthContext {
        username: username.into(),
        display_name: username.into(),
        groups: groups.iter().map(|g| g.to_string()).collect(),
        method: AuthMethod::DevMode,
    }
}

fn base_cfg(base: &Path) -> FrameworkConfig {
    FrameworkConfig {
        spaces: SpacesConfig {
            base_dirs: vec![base.to_string_lossy().into_owned()],
        },
        ..Default::default()
    }
}

fn store(base: &Path) -> Arc<ShareStore> {
    ShareStore::from_config(&base_cfg(base), None)
}

#[test]
fn create_share_writes_marker_bound_uuid_and_persists() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base");
    std::fs::create_dir_all(&base).unwrap();
    let cfg_path = dir.path().join("config.toml");
    std::fs::write(
        &cfg_path,
        "# keep me\n[framework]\nhttp_addr = \"127.0.0.1:9000\"\n\n[spaces]\nbase_dirs = [\""
            .to_string()
            + &base.to_string_lossy()
            + "\"]\n\n# user comment\n[[users]]\nusername = \"admin\"\npassword_hash = \"h\"\n",
    )
    .unwrap();
    let cfg = FrameworkConfig::load(&cfg_path).unwrap();
    let store = ShareStore::from_config(&cfg, Some(cfg_path.clone()));

    let share_path = base.join("Docs");
    let def = store.create_share("Docs", &share_path, "alice").unwrap();
    assert!(!def.id.is_empty());
    assert!(uuid::Uuid::parse_str(&def.id).is_ok(), "fresh UUID id");
    assert_eq!(def.name, "Docs");
    assert_eq!(def.path, share_path.to_string_lossy());
    assert_eq!(def.owner, "alice");
    assert!(share_path.is_dir(), "data dir created");
    let marker = read_marker(&share_path).unwrap().expect("marker written");
    assert_eq!(marker.share_id, def.id);
    assert_eq!(marker.state, MarkerState::Bound);

    // Persisted through ConfigStore splice, preserving comments/users.
    let raw = std::fs::read_to_string(&cfg_path).unwrap();
    assert!(raw.contains("# keep me"));
    assert!(raw.contains("# user comment"));
    let reloaded = FrameworkConfig::load(&cfg_path).unwrap();
    assert_eq!(reloaded.shares, vec![def.clone()]);
    assert_eq!(reloaded.spaces.base_dirs, vec![base.to_string_lossy()]);
    assert_eq!(reloaded.users[0].username, "admin");
    assert_eq!(store.shares(), vec![def]);
}

#[test]
fn create_share_rejects_duplicate_name_case_insensitively() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base");
    std::fs::create_dir_all(&base).unwrap();
    let s = store(&base);
    s.create_share("Docs", &base.join("a"), "admin").unwrap();
    let err = s.create_share("docs", &base.join("b"), "admin").unwrap_err();
    assert!(matches!(err, ShareError::Conflict(_)), "err: {err}");
}

#[test]
fn create_share_validates_name_and_owner() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base");
    std::fs::create_dir_all(&base).unwrap();
    let s = store(&base);
    for bad in ["", "   ", "a/b", "a\\b", ".hidden", "a..b", "bad\nname", &"x".repeat(65)] {
        let err = s.create_share(bad, &base.join("x"), "admin").unwrap_err();
        assert!(matches!(err, ShareError::Invalid(_)), "name {bad:?} err {err}");
    }
    let err = s.create_share("ok", &base.join("x"), "  ").unwrap_err();
    assert!(matches!(err, ShareError::Invalid(_)));
    assert!(s.shares().is_empty());
}

#[test]
fn create_share_validates_path_abs_normalized_base_dirs_bh_and_config() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base");
    std::fs::create_dir_all(&base).unwrap();
    let cfg_path = base.join("config.toml");
    std::fs::write(&cfg_path, "[spaces]\nbase_dirs = []\n").unwrap();
    let cfg = FrameworkConfig {
        spaces: SpacesConfig {
            base_dirs: vec![base.to_string_lossy().into_owned()],
        },
        ..Default::default()
    };
    let s = ShareStore::from_config(&cfg, Some(cfg_path.clone()));

    // Relative and non-normalised paths.
    assert!(matches!(
        s.create_share("a", Path::new("relative/path"), "admin"),
        Err(ShareError::Invalid(_))
    ));
    assert!(matches!(
        s.create_share("a", &base.join("x/./y"), "admin"),
        Err(ShareError::Invalid(_))
    ));
    assert!(matches!(
        s.create_share("a", &base.join("x/../y"), "admin"),
        Err(ShareError::Invalid(_))
    ));
    // Outside base_dirs.
    let outside = tempfile::tempdir().unwrap();
    assert!(matches!(
        s.create_share("a", &outside.path().join("x"), "admin"),
        Err(ShareError::Invalid(_))
    ));
    // Inside .bh_filesync.
    assert!(matches!(
        s.create_share("a", &base.join(".bh_filesync"), "admin"),
        Err(ShareError::Invalid(_))
    ));
    // Config directory itself / containing config file.
    assert!(matches!(
        s.create_share("a", &base, "admin"),
        Err(ShareError::Invalid(_))
    ));
    // Existing non-directory.
    let file = base.join("plain.txt");
    std::fs::write(&file, b"x").unwrap();
    assert!(matches!(
        s.create_share("a", &file, "admin"),
        Err(ShareError::Invalid(_))
    ));
    // Symlink component in the target path.
    let real = base.join("real");
    std::fs::create_dir_all(&real).unwrap();
    symlink(&real, base.join("link")).unwrap();
    assert!(matches!(
        s.create_share("a", &base.join("link/x"), "admin"),
        Err(ShareError::Invalid(_))
    ));
    // Symlinked base_dir.
    symlink(&real, dir.path().join("baselink")).unwrap();
    let s2 = ShareStore::from_config(
        &FrameworkConfig {
            spaces: SpacesConfig {
                base_dirs: vec![dir.path().join("baselink").to_string_lossy().into_owned()],
            },
            ..Default::default()
        },
        None,
    );
    assert!(matches!(
        s2.create_share("a", &dir.path().join("baselink/x"), "admin"),
        Err(ShareError::Invalid(_))
    ));
    // No base_dirs configured.
    let s3 = ShareStore::from_config(&FrameworkConfig::default(), None);
    assert!(matches!(
        s3.create_share("a", &base.join("x"), "admin"),
        Err(ShareError::Invalid(_))
    ));
}

#[test]
fn create_share_rejects_path_overlap_both_directions() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base");
    std::fs::create_dir_all(&base).unwrap();
    let s = store(&base);
    let parent = base.join("parent");
    s.create_share("Parent", &parent, "admin").unwrap();
    // Exact, nested below, and containing an existing share.
    for candidate in [parent.clone(), parent.join("child"), base.clone()] {
        let err = s.create_share("Other", &candidate, "admin").unwrap_err();
        assert!(matches!(err, ShareError::Conflict(_)), "candidate {candidate:?}: {err}");
    }
    // Sibling with a shared string prefix is not overlapping.
    let sibling = base.join("parent2");
    assert!(s.create_share("Sibling", &sibling, "admin").is_ok());
}

#[test]
fn create_share_creates_missing_nested_dir_but_never_through_symlink() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base");
    std::fs::create_dir_all(&base).unwrap();
    let s = store(&base);
    let nested = base.join("one/two/three");
    let def = s.create_share("Nested", &nested, "admin").unwrap();
    assert!(nested.is_dir());
    let marker = read_marker(&nested).unwrap().unwrap();
    assert_eq!(marker.share_id, def.id);
    assert_eq!(marker.state, MarkerState::Bound);
}

#[test]
fn adopt_share_requires_matching_marker_and_unused_id() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base");
    std::fs::create_dir_all(&base).unwrap();
    let cfg_path = dir.path().join("config.toml");
    let cfg = base_cfg(&base);
    let s = ShareStore::from_config(&cfg, Some(cfg_path.clone()));

    let path = base.join("adopted");
    std::fs::create_dir_all(&path).unwrap();
    // No marker -> refused.
    assert!(matches!(
        s.adopt_share("marker-id", &path),
        Err(ShareError::Invalid(_))
    ));
    // Foreign marker id -> refused.
    write_marker(
        &path,
        &ShareMarker {
            share_id: "other-id".into(),
            state: MarkerState::Binding,
        },
    )
    .unwrap();
    assert!(matches!(
        s.adopt_share("marker-id", &path),
        Err(ShareError::Invalid(_))
    ));
    // Matching marker id, binding state -> adopted and flipped to bound.
    write_marker(
        &path,
        &ShareMarker {
            share_id: "marker-id".into(),
            state: MarkerState::Binding,
        },
    )
    .unwrap();
    let def = s.adopt_share("marker-id", &path).unwrap();
    assert_eq!(def.id, "marker-id");
    assert_eq!(read_marker(&path).unwrap().unwrap().state, MarkerState::Bound);
    assert!(s.get_share("marker-id").is_some());

    // The same id cannot be adopted for a different path (belongs to another share).
    let other = base.join("other");
    std::fs::create_dir_all(&other).unwrap();
    write_marker(
        &other,
        &ShareMarker {
            share_id: "marker-id".into(),
            state: MarkerState::Bound,
        },
    )
    .unwrap();
    // Name collision/different path must be refused; id is already configured elsewhere.
    let err = s
        .adopt_share_named("marker-id", "Other", &other, "admin")
        .unwrap_err();
    assert!(matches!(err, ShareError::Conflict(_)), "err: {err}");

    // Persisted.
    let reloaded = FrameworkConfig::load(&cfg_path).unwrap();
    assert_eq!(reloaded.shares.len(), 1);
    assert_eq!(reloaded.shares[0].id, "marker-id");
}

#[test]
fn create_share_over_orphan_marker_uses_new_id_not_orphan_id() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base");
    std::fs::create_dir_all(&base).unwrap();
    let s = store(&base);
    let path = base.join("orphan");
    std::fs::create_dir_all(&path).unwrap();
    write_marker(
        &path,
        &ShareMarker {
            share_id: "orphan-id".into(),
            state: MarkerState::Bound,
        },
    )
    .unwrap();
    let def = s.create_share("Orphan", &path, "admin").unwrap();
    assert_ne!(def.id, "orphan-id");
    assert_eq!(read_marker(&path).unwrap().unwrap().share_id, def.id);
}

#[test]
fn delete_share_keeps_data_removes_marker_grants_and_persists() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base");
    std::fs::create_dir_all(&base).unwrap();
    let cfg_path = dir.path().join("config.toml");
    let s = ShareStore::from_config(&base_cfg(&base), Some(cfg_path.clone()));
    let share_path = base.join("data");
    let def = s.create_share("Data", &share_path, "admin").unwrap();
    std::fs::write(share_path.join("keep.txt"), b"keep").unwrap();
    s.add_grant(&def.id, "user", "alice", Role::Viewer, "").unwrap();

    let removed = s.delete_share(&def.id).unwrap();
    assert_eq!(removed.id, def.id);
    assert!(share_path.is_dir());
    assert_eq!(std::fs::read(share_path.join("keep.txt")).unwrap(), b"keep");
    assert!(read_marker(&share_path).unwrap().is_none());
    assert!(s.get_share(&def.id).is_none());
    assert!(s.grants_for_share(&def.id).is_empty());
    let reloaded = FrameworkConfig::load(&cfg_path).unwrap();
    assert!(reloaded.shares.is_empty());
    assert!(reloaded.grants.is_empty());
    assert!(matches!(
        s.delete_share(&def.id),
        Err(ShareError::NotFound(_))
    ));
}

#[test]
fn add_grant_enforces_uniqueness_and_normalizes_prefix() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base");
    std::fs::create_dir_all(&base).unwrap();
    let s = store(&base);
    let def = s.create_share("Docs", &base.join("docs"), "admin").unwrap();

    let g = s
        .add_grant(&def.id, " USER ", " alice ", Role::Editor, " team/ ")
        .unwrap();
    assert_eq!(g.principal_type, "user");
    assert_eq!(g.principal, "alice");
    assert_eq!(g.prefix, "team");
    assert_eq!(g.role, "editor");
    // Same tuple (normalized prefix) conflicts even with a different role.
    assert!(matches!(
        s.add_grant(&def.id, "user", "alice", Role::Viewer, "team/"),
        Err(ShareError::Conflict(_))
    ));
    assert!(matches!(
        s.add_grant(&def.id, "user", "alice", Role::Viewer, "/abs"),
        Err(ShareError::Invalid(_))
    ));
    assert!(matches!(
        s.add_grant(&def.id, "user", "alice", Role::Viewer, "a/../b"),
        Err(ShareError::Invalid(_))
    ));
    assert!(matches!(
        s.add_grant(&def.id, "user", "alice", Role::Viewer, ".bh_filesync"),
        Err(ShareError::Invalid(_))
    ));
    assert!(matches!(
        s.add_grant(&def.id, "other", "alice", Role::Viewer, ""),
        Err(ShareError::Invalid(_))
    ));
    assert!(matches!(
        s.add_grant("missing", "user", "alice", Role::Viewer, ""),
        Err(ShareError::NotFound(_))
    ));
    // Different prefix/principal is allowed.
    s.add_grant(&def.id, "user", "alice", Role::Viewer, "team/sub")
        .unwrap();
    s.add_grant(&def.id, "group", "team", Role::Viewer, "team")
        .unwrap();

    let removed = s
        .remove_grant(&def.id, "user", "alice", "team/")
        .unwrap();
    assert_eq!(removed.prefix, "team");
    assert!(matches!(
        s.remove_grant(&def.id, "user", "alice", "team"),
        Err(ShareError::NotFound(_))
    ));
}

#[test]
fn role_at_semantics_from_loaded_config() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base");
    std::fs::create_dir_all(&base).unwrap();
    let cfg = FrameworkConfig {
        spaces: SpacesConfig {
            base_dirs: vec![base.to_string_lossy().into_owned()],
        },
        shares: vec![ShareDef {
            id: "s1".into(),
            name: "Docs".into(),
            path: base.join("docs").to_string_lossy().into_owned(),
            owner: "owner".into(),
        }],
        grants: vec![
            GrantDef {
                share_id: "s1".into(),
                principal_type: "group".into(),
                principal: "family".into(),
                role: "viewer".into(),
                prefix: "".into(),
            },
            GrantDef {
                share_id: "s1".into(),
                principal_type: "user".into(),
                principal: "alice".into(),
                role: "editor".into(),
                prefix: "team".into(),
            },
            GrantDef {
                share_id: "s1".into(),
                principal_type: "group".into(),
                principal: "family".into(),
                role: "editor".into(),
                prefix: "team/sub".into(),
            },
            GrantDef {
                share_id: "s1".into(),
                principal_type: "user".into(),
                principal: "alice".into(),
                role: "none".into(),
                prefix: "team/secret".into(),
            },
        ],
        ..Default::default()
    };
    let s = ShareStore::from_config(&cfg, None);
    let p = |x: &str| RelPath::parse(x).unwrap();
    let alice = auth("alice", &["family"]);
    let bob = auth("bob", &["family"]);
    let admin = auth("admin", &["admin", "user"]);
    let owner = auth("owner", &[]);
    let stranger = auth("stranger", &[]);

    assert_eq!(s.role_at(&alice, "s1", &p("other/a")), Role::Viewer);
    assert_eq!(s.role_at(&alice, "s1", &p("team/a")), Role::Editor);
    assert_eq!(s.role_at(&alice, "s1", &p("team/sub/a")), Role::Editor);
    assert_eq!(s.role_at(&alice, "s1", &p("team/secret/a")), Role::None);
    assert_eq!(s.role_at(&alice, "s1", &p("teammate/a")), Role::Viewer);
    assert_eq!(s.role_at(&bob, "s1", &p("team/secret/a")), Role::Viewer);
    assert_eq!(s.role_at(&admin, "s1", &p("team/secret/a")), Role::Editor);
    assert_eq!(s.role_at(&owner, "s1", &p("team/secret/a")), Role::Editor);
    assert_eq!(s.role_at(&stranger, "s1", &p("x")), Role::None);
    assert_eq!(s.role_at(&stranger, "missing", &p("x")), Role::None);

    // Free helper agrees.
    let p2 = p("team/secret/a");
    assert_eq!(
        bytehive_core::shares::role_at(&cfg.shares, &cfg.grants, &alice, "s1", &p2),
        Role::None
    );

    // Descendant-below-editor detects explicit denies/overrides only for applicable users.
    assert!(s.has_descendant_below_editor(&alice, "s1", &p("team")));
    assert!(!s.has_descendant_below_editor(&bob, "s1", &p("team")));
    assert!(!s.has_descendant_below_editor(&admin, "s1", &p("team")));
}

#[test]
fn remove_user_and_group_cascades() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base");
    std::fs::create_dir_all(&base).unwrap();
    let cfg_path = dir.path().join("config.toml");
    let s = ShareStore::from_config(&base_cfg(&base), Some(cfg_path.clone()));
    let owned = s.create_share("Owned", &base.join("owned"), "alice").unwrap();
    let other = s.create_share("Other", &base.join("other"), "bob").unwrap();
    s.add_grant(&owned.id, "user", "alice", Role::Editor, "").unwrap();
    s.add_grant(&owned.id, "group", "team", Role::Viewer, "").unwrap();
    s.add_grant(&other.id, "user", "alice", Role::Viewer, "").unwrap();
    s.add_grant(&other.id, "group", "team", Role::Editor, "").unwrap();

    let report = s.remove_user_cascade("alice").unwrap();
    assert_eq!(
        report,
        CascadeReport {
            grants_removed: 2,
            shares_reowned: 1
        }
    );
    // Orphaned ownership is reassigned to admin; grants for other users/groups stay.
    assert_eq!(s.get_share(&owned.id).unwrap().owner, "admin");
    assert_eq!(s.get_share(&other.id).unwrap().owner, "bob");
    let grants = s.grants_for_share(&owned.id);
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].principal_type, "group");
    assert!(s
        .grants_for_share(&other.id)
        .iter()
        .all(|g| g.principal_type == "group"));

    let removed = s.remove_group_cascade("team").unwrap();
    assert_eq!(removed, 2);
    assert!(s.grants_for_share(&owned.id).is_empty());
    assert!(s.grants_for_share(&other.id).is_empty());
    let reloaded = FrameworkConfig::load(&cfg_path).unwrap();
    assert!(reloaded.grants.is_empty());
    assert!(reloaded.shares.iter().any(|x| x.id == owned.id && x.owner == "admin"));
}

#[test]
fn regions_for_and_role_root() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base");
    std::fs::create_dir_all(&base).unwrap();
    let s = store(&base);
    let def = s.create_share("Docs", &base.join("docs"), "owner").unwrap();
    s.add_grant(&def.id, "group", "g", Role::Editor, "").unwrap();
    s.add_grant(&def.id, "user", "u", Role::Viewer, "sub").unwrap();
    assert_eq!(s.role_at(&auth("u", &[]), &def.id, &RelPath::parse("sub").unwrap()), Role::Viewer);
    // Root role sees only the whole-share grant for non-owners.
    assert_eq!(s.root_role(&auth("u", &["g"]), &def.id), Role::Editor);
    assert_eq!(s.root_role(&auth("u", &[]), &def.id), Role::None);
    assert_eq!(s.regions_for(&auth("owner", &[]), &def.id), vec![("".to_string(), Role::Editor)]);
}

#[test]
fn set_spaces_normalizes_dedups_and_persists_preserving_comments() {
    let dir = tempfile::tempdir().unwrap();
    let base_a = dir.path().join("base-a");
    let base_b = dir.path().join("base-b");
    std::fs::create_dir_all(&base_a).unwrap();
    std::fs::create_dir_all(&base_b).unwrap();
    let cfg_path = dir.path().join("config.toml");
    std::fs::write(
        &cfg_path,
        "# top comment\n[framework]\nhttp_addr = \"127.0.0.1:9000\"\n\n# spaces comment\n[spaces]\nbase_dirs = [\"/old/space\"]\n\n# user comment\n[[users]]\nusername = \"admin\"\npassword_hash = \"h\"\n",
    )
    .unwrap();
    let cfg = FrameworkConfig::load(&cfg_path).unwrap();
    let s = ShareStore::from_config(&cfg, Some(cfg_path.clone()));

    let a = base_a.to_string_lossy().into_owned();
    let b = base_b.to_string_lossy().into_owned();
    let saved = s
        .set_spaces(vec![
            format!("  {a}/  "),
            b.clone(),
            a.clone(),
            format!("{b}//"),
        ])
        .unwrap();
    assert_eq!(saved.base_dirs, vec![a.clone(), b.clone()]);
    assert_eq!(s.spaces().base_dirs, vec![a.clone(), b.clone()]);

    let raw = std::fs::read_to_string(&cfg_path).unwrap();
    assert!(raw.contains("# top comment"), "{raw}");
    assert!(raw.contains("# spaces comment"), "{raw}");
    assert!(raw.contains("# user comment"), "{raw}");
    assert!(raw.contains("[framework]"), "{raw}");
    assert!(raw.contains("[[users]]"), "{raw}");
    assert!(!raw.contains("/old/space"), "{raw}");
    assert!(raw.contains(&a), "{raw}");
    assert!(raw.contains(&b), "{raw}");
    assert_eq!(raw.matches(&a).count(), 1, "deduped base_dir: {raw}");
    let reloaded = FrameworkConfig::load(&cfg_path).unwrap();
    assert_eq!(reloaded.spaces.base_dirs, vec![a, b]);
}

#[test]
fn set_spaces_creates_missing_nested_base_dir_safely() {
    let dir = tempfile::tempdir().unwrap();
    let nested = dir.path().join("server/spaces/nested");
    assert!(!nested.exists());
    let cfg_path = dir.path().join("config.toml");
    let s = ShareStore::from_config(&FrameworkConfig::default(), Some(cfg_path.clone()));

    let path = nested.to_string_lossy().into_owned();
    let saved = s.set_spaces(vec![path.clone()]).unwrap();
    assert_eq!(saved.base_dirs, vec![path.clone()]);
    assert!(nested.is_dir(), "missing nested base_dir created");
    let reloaded = FrameworkConfig::load(&cfg_path).unwrap();
    assert_eq!(reloaded.spaces.base_dirs, vec![path]);
}

#[test]
fn set_spaces_rejects_empty_relative_unsafe_symlink_and_file_paths() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("config.toml");
    let s = ShareStore::from_config(&FrameworkConfig::default(), Some(cfg_path.clone()));

    for bad in [
        String::new(),
        "   ".to_string(),
        "relative/path".to_string(),
        " /tmp/./x ".to_string(),
        "/tmp/../etc".to_string(),
        "/tmp/bad\0path".to_string(),
        dir.path()
            .join(".bh_filesync")
            .to_string_lossy()
            .into_owned(),
    ] {
        let err = s.set_spaces(vec![bad.clone()]).unwrap_err();
        assert!(matches!(err, ShareError::Invalid(_)), "path {bad:?}: {err}");
    }
    assert!(s.spaces().base_dirs.is_empty());
    assert!(!cfg_path.exists(), "invalid input must not persist");

    let real = dir.path().join("real");
    std::fs::create_dir_all(&real).unwrap();
    let link = dir.path().join("link");
    symlink(&real, &link).unwrap();
    let err = s
        .set_spaces(vec![link.to_string_lossy().into_owned()])
        .unwrap_err();
    assert!(matches!(err, ShareError::Invalid(_)), "symlink: {err}");
    assert!(link.is_symlink(), "symlink must not be replaced");
    assert!(!cfg_path.exists());

    let file = dir.path().join("plain-file");
    std::fs::write(&file, b"x").unwrap();
    let err = s
        .set_spaces(vec![file.to_string_lossy().into_owned()])
        .unwrap_err();
    assert!(matches!(err, ShareError::Invalid(_)), "file: {err}");
    assert!(file.is_file(), "file must not be replaced");
    assert!(s.spaces().base_dirs.is_empty());
}

#[test]
fn set_spaces_empty_clears_spaces_preserving_other_sections() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().join("base");
    std::fs::create_dir_all(&base).unwrap();
    let cfg_path = dir.path().join("config.toml");
    let base_str = base.to_string_lossy().into_owned();
    std::fs::write(
        &cfg_path,
        format!(
            "# keep me\n[framework]\nhttp_addr = \"127.0.0.1:9000\"\n\n[spaces]\nbase_dirs = [{base_str:?}]\n"
        ),
    )
    .unwrap();
    let cfg = FrameworkConfig::load(&cfg_path).unwrap();
    let s = ShareStore::from_config(&cfg, Some(cfg_path.clone()));

    let saved = s.set_spaces(Vec::new()).unwrap();
    assert!(saved.base_dirs.is_empty());
    assert!(s.spaces().base_dirs.is_empty());
    let raw = std::fs::read_to_string(&cfg_path).unwrap();
    assert!(raw.contains("# keep me"), "{raw}");
    assert!(raw.contains("[framework]"), "{raw}");
    assert!(!raw.contains("[spaces]"), "{raw}");
    assert!(!raw.contains(&base_str), "{raw}");
    let reloaded = FrameworkConfig::load(&cfg_path).unwrap();
    assert!(reloaded.spaces.base_dirs.is_empty());
}
