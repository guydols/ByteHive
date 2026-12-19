use super::*;

#[test]
fn argon2_roundtrip() {
    let h = hash_password("s3cr3t");
    assert!(h.starts_with("$argon2id$"));
    assert!(verify_password(&h, "s3cr3t").unwrap());
    assert!(!verify_password(&h, "wrong").unwrap());
    // Two hashes of the same password differ (random salt).
    assert_ne!(h, hash_password("s3cr3t"));
}

#[test]
fn legacy_sha256_is_rejected_with_distinct_error() {
    let legacy = "a".repeat(64);
    assert_eq!(
        verify_password(&legacy, "anything").unwrap_err(),
        VerifyError::LegacyHash
    );
    assert_eq!(
        verify_password("not-a-hash", "anything").unwrap_err(),
        VerifyError::InvalidFormat
    );
}

#[test]
fn constant_eq_works() {
    assert!(constant_eq("abc", "abc"));
    assert!(!constant_eq("abc", "abd"));
    assert!(!constant_eq("abc", "abcd"));
}
