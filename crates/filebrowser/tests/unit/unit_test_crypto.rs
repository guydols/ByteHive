use super::*;

#[test]
fn hash_password_returns_argon2_phc_string() {
    let h = hash_password("test");
    assert!(h.starts_with("$argon2id$"), "hash: {h}");
    assert!(verify_password(&h, "test"));
    assert!(!verify_password(&h, "wrong"));
    assert!(!verify_password(&"a".repeat(64), "test"));
}

#[test]
fn verify_password_wrapper_rejects_invalid_format() {
    assert!(!verify_password("not-a-hash", "test"));
}

#[test]
fn now_ms_returns_current_epoch_millis() {
    let now = now_ms();
    assert!(now > 1_000_000_000_000, "now_ms too small: {now}");
}
