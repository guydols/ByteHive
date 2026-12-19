use super::*;
use bytehive_core::shares::Role;
use std::path::Path;

#[test]
fn policy_full_editor_detached_and_read_only_helpers() {
    let full = PathPolicy::full_editor();
    assert!(full.is_full());
    assert!(full.has_editor());
    assert!(!full.is_read_only());
    assert!(full.can_write(Path::new("a/b.txt")));
    assert_eq!(full.regions().len(), 1);
    assert!(full.detached().is_empty());
    assert!(!full.is_detached());
    assert_eq!(full.role_of_prefix(""), Role::Editor);

    // Viewer-only share has no editor.
    let ro = PathPolicy::from_regions(vec![(String::new(), Role::Viewer)]);
    assert!(!ro.is_full());
    assert!(!ro.has_editor());
    assert!(ro.is_read_only());

    // Non-root editor region counts as having an editor.
    let mut mixed = PathPolicy::from_regions(vec![("sub".into(), Role::Editor)]);
    assert!(mixed.has_editor());
    mixed.mark_detached("sub");
    mixed.mark_detached("");
    assert!(mixed.detached().contains("sub"));
    assert!(mixed.detached().contains("/"));
    assert!(mixed.is_detached());

    // Non-readable old regions are skipped; empty root lost maps to "/".
    let none_old = PathPolicy::from_regions(vec![
        ("hidden".into(), Role::None),
        ("ok".into(), Role::Editor),
    ]);
    let mut none_old = none_old;
    let lost = none_old.apply_changed(vec![("ok".into(), Role::Viewer)]);
    assert!(lost.is_empty());
    assert!(!none_old.is_detached());

    let mut root_full = PathPolicy::from_regions(vec![(String::new(), Role::Editor)]);
    let lost_root = root_full.apply_changed(vec![]);
    assert_eq!(lost_root, vec![String::new()]);
    assert!(root_full.detached().contains("/"));
    assert!(!root_full.can_read(Path::new("anything")));
}
