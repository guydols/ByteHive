use bytehive_filebrowser::crypto::{constant_eq, hash_password, verify_password};

#[test]
fn hash_password_returns_argon2_phc_string() {
    let h = hash_password("test");
    assert!(h.starts_with("$argon2id$"), "hash: {h}");
    assert!(verify_password(&h, "test"));
    assert!(!verify_password(&h, "wrong"));
    assert!(!verify_password(&"a".repeat(64), "test"));
}

#[test]
fn constant_eq_works() {
    assert!(constant_eq("abc", "abc"));
    assert!(!constant_eq("abc", "abcd"));
    assert!(!constant_eq("abc", "abd"));
    assert!(!constant_eq("", "a"));
    assert!(constant_eq("", ""));
}
