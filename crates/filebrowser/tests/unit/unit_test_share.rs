use super::*;
use crate::crypto::{hash_password, now_ms};

fn make_share(password: Option<&str>, expires_ms: Option<u64>) -> PublicLink {
    PublicLink {
        share_id: String::new(),
        prefix: String::new(),
        token: "tok123".into(),
        path: "docs/file.txt".into(),
        is_dir: false,
        name: "file.txt".into(),
        password_protected: password.is_some(),
        password_hash: password.map(hash_password),
        expires_ms,
        created_by: "alice".into(),
        created_user_id: String::new(),
        created_ms: now_ms(),
        download_count: 0,
    }
}

#[test]
fn not_expired_when_no_expiry() {
    let share = make_share(None, None);
    assert!(!share.is_expired());
    assert!(!share.is_expired_at(now_ms() + 999_999_999));
}

#[test]
fn not_expired_when_future_expiry() {
    let share = make_share(None, Some(now_ms() + 60_000));
    assert!(!share.is_expired());
}

#[test]
fn expired_when_past_expiry() {
    let share = make_share(None, Some(now_ms() - 1));
    assert!(share.is_expired());
}

#[test]
fn is_expired_at_uses_provided_time() {
    let expire_at = 1_000_000u64;
    let share = make_share(None, Some(expire_at));
    assert!(share.is_expired_at(expire_at + 1));
    assert!(!share.is_expired_at(expire_at - 1));
}

#[test]
fn check_password_no_password_always_true() {
    let share = make_share(None, None);
    assert!(share.check_password("anything"));
    assert!(share.check_password(""));
}

#[test]
fn check_password_correct_password() {
    let share = make_share(Some("s3cr3t"), None);
    assert!(share.check_password("s3cr3t"));
}

#[test]
fn check_password_wrong_password() {
    let share = make_share(Some("s3cr3t"), None);
    assert!(!share.check_password("wrong"));
    assert!(!share.check_password(""));
}

#[test]
fn share_fields_are_preserved() {
    let share = make_share(Some("pw"), Some(9999));
    assert_eq!(share.token, "tok123");
    assert_eq!(share.name, "file.txt");
    assert!(share.password_protected);
    assert_eq!(share.expires_ms, Some(9999));
}

fn map_link(
    token: &str,
    share_id: &str,
    path: &str,
    prefix: &str,
    name: &str,
) -> PublicLink {
    PublicLink {
        token: token.into(),
        share_id: share_id.into(),
        prefix: prefix.into(),
        path: path.into(),
        is_dir: path.ends_with('/') || name.is_empty(),
        name: name.into(),
        password_protected: true,
        password_hash: Some("hash".into()),
        expires_ms: Some(1234),
        created_by: "alice".into(),
        created_user_id: "id-alice".into(),
        created_ms: 99,
        download_count: 7,
    }
}

#[test]
fn path_matches_prefix_uses_component_boundaries() {
    assert!(path_matches_prefix("a", "a"));
    assert!(path_matches_prefix("a/b", "a"));
    assert!(path_matches_prefix("a/b/c", "a"));
    assert!(!path_matches_prefix("ab", "a"));
    assert!(!path_matches_prefix("a_b", "a"));
    assert!(!path_matches_prefix("a2/b", "a"));
    assert!(!path_matches_prefix("a", "a/b"));
    assert!(!path_matches_prefix("", "a"));
    assert!(path_matches_prefix("", ""));
}

#[test]
fn transform_links_for_rename_moves_exact_and_descendants_only_for_share() {
    let mut map = HashMap::new();
    for link in [
        map_link("exact", "s1", "dir", "dir", "dir"),
        map_link("desc", "s1", "dir/a.txt", "stale", "old.txt"),
        map_link("sibling", "s1", "dir2/a.txt", "dir2/a.txt", "a.txt"),
        map_link("othershare", "s2", "dir/a.txt", "dir/a.txt", "a.txt"),
        map_link("file", "s1", "old.txt", "old.txt", "old.txt"),
    ] {
        map.insert(link.token.clone(), link);
    }

    let changed = transform_links_for_rename(&mut map, "s1", "dir", "moved");
    assert_eq!(changed.len(), 2);

    let exact = map.get("exact").unwrap();
    assert_eq!(exact.path, "moved");
    assert_eq!(exact.prefix, "moved");
    assert_eq!(exact.name, "moved");
    // Identity/password/expiry fields are preserved.
    assert_eq!(exact.password_hash.as_deref(), Some("hash"));
    assert_eq!(exact.created_by, "alice");
    assert_eq!(exact.created_user_id, "id-alice");
    assert_eq!(exact.expires_ms, Some(1234));
    assert_eq!(exact.download_count, 7);

    let desc = map.get("desc").unwrap();
    assert_eq!(desc.path, "moved/a.txt");
    assert_eq!(desc.prefix, "moved/a.txt");
    assert_eq!(desc.name, "a.txt");
    assert_eq!(desc.token, "desc");

    assert_eq!(map.get("sibling").unwrap().path, "dir2/a.txt");
    assert_eq!(map.get("othershare").unwrap().path, "dir/a.txt");
    assert_eq!(map.get("file").unwrap().path, "old.txt");

    // File rename updates basename and prefix together.
    let changed = transform_links_for_rename(&mut map, "s1", "old.txt", "new.txt");
    assert_eq!(changed.len(), 1);
    let file = map.get("file").unwrap();
    assert_eq!(file.path, "new.txt");
    assert_eq!(file.prefix, "new.txt");
    assert_eq!(file.name, "new.txt");
}

#[test]
fn revoke_links_under_removes_exact_descendants_and_respects_share() {
    let mut map = HashMap::new();
    for link in [
        map_link("old", "s1", "old", "old", "old"),
        map_link("old_child", "s1", "old/a.txt", "old/a.txt", "a.txt"),
        map_link("old2", "s1", "old2/a.txt", "old2/a.txt", "a.txt"),
        map_link("keep", "s1", "keep.txt", "keep.txt", "keep.txt"),
        map_link("othershare", "s2", "old/a.txt", "old/a.txt", "a.txt"),
    ] {
        map.insert(link.token.clone(), link);
    }

    let removed = revoke_links_under(&mut map, "s1", &["old".to_string()]);
    let mut tokens: Vec<&str> = removed.iter().map(|l| l.token.as_str()).collect();
    tokens.sort();
    assert_eq!(tokens, vec!["old", "old_child"]);
    assert!(!map.contains_key("old"));
    assert!(!map.contains_key("old_child"));
    assert!(map.contains_key("old2"));
    assert!(map.contains_key("keep"));
    assert!(map.contains_key("othershare"));

    // Multiple prefixes are unioned.
    let removed = revoke_links_under(
        &mut map,
        "s1",
        &["keep.txt".to_string(), "missing".to_string()],
    );
    assert_eq!(removed.len(), 1);
    assert_eq!(removed[0].token, "keep");
    assert_eq!(map.len(), 2);

    // Boundary prefix does not remove sibling names.
    let mut boundary = HashMap::new();
    boundary.insert(
        "foobar".to_string(),
        map_link("foobar", "s1", "foobar/x", "foobar/x", "x"),
    );
    assert!(revoke_links_under(&mut boundary, "s1", &["foo".to_string()]).is_empty());
    assert!(boundary.contains_key("foobar"));
}
