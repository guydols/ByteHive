use super::*;
use bytehive_core::config::{FrameworkConfig, GrantDef, ShareDef};
use bytehive_core::users::{AuthContext, AuthMethod};

fn auth(user: &str, groups: &[&str]) -> AuthContext {
    AuthContext {
        username: user.into(),
        display_name: user.into(),
        groups: groups.iter().map(|g| g.to_string()).collect(),
        method: AuthMethod::DevMode,
    }
}

fn store(grants: Vec<GrantDef>) -> Arc<ShareStore> {
    ShareStore::from_config(
        &FrameworkConfig {
            shares: vec![ShareDef {
                id: "s1".into(),
                name: "Docs".into(),
                path: "/tmp/none".into(),
                owner: "owner".into(),
            }],
            grants,
            ..Default::default()
        },
        None,
    )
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
fn visibility_bare_ancestors_and_roles() {
    let s = store(vec![grant("user", "alice", "viewer", "team/docs")]);
    let v = AccessView::new(s, auth("alice", &["user"]), "s1");
    assert!(v.is_visible(Path::new("team/docs/a.txt"), false));
    assert!(v.is_visible(Path::new("team/docs"), true));
    assert!(v.is_visible(Path::new("team"), true));
    assert!(!v.is_visible(Path::new("team"), false));
    assert!(!v.is_visible(Path::new("team/other"), true));
    assert!(v.is_bare_ancestor(Path::new("team")));
    assert!(!v.can_write_path(Path::new("team/docs/a.txt")));
    assert_eq!(v.role_at(Path::new("team/docs/a.txt")), Role::Viewer);
}

#[test]
fn delete_translation_expands_ancestor_to_prefix() {
    let s = store(vec![
        grant("user", "alice", "editor", "team/docs"),
        grant("user", "alice", "viewer", "team/pics"),
    ]);
    let v = AccessView::new(s, auth("alice", &["user"]), "s1");
    let out = translate_delete_paths(&v, &[PathBuf::from("team")]);
    assert_eq!(
        out,
        vec![PathBuf::from("team/docs"), PathBuf::from("team/pics")]
    );
    // Fully unrelated deletes are dropped.
    assert!(translate_delete_paths(&v, &[PathBuf::from("other")]).is_empty());
    // Directly visible path stays as-is.
    assert_eq!(
        translate_delete_paths(&v, &[PathBuf::from("team/docs/a.txt")]),
        vec![PathBuf::from("team/docs/a.txt")]
    );
}

#[test]
fn inbound_ledger_filter_only_editor() {
    let s = store(vec![
        grant("user", "alice", "editor", "edit"),
        grant("user", "alice", "viewer", "read"),
    ]);
    let v = AccessView::new(s, auth("alice", &["user"]), "s1");
    let mk = |p: &str| TombstoneDto {
        path: PathBuf::from(p),
        deleted_at_ms: 1,
        deleter_node: "n".into(),
        prev_hash: None,
        prev_mtime_ms: None,
        alive: false,
    };
    let (kept, dropped) = filter_ledger_inbound(&v, vec![mk("edit/a"), mk("read/b"), mk("nope/c")]);
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].path, PathBuf::from("edit/a"));
    assert_eq!(dropped, 2);
}
