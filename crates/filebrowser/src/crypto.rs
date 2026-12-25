use std::time::{SystemTime, UNIX_EPOCH};

/// Hash a public-link password with argon2id via the shared core helper.
pub fn hash_password(pw: &str) -> String {
    bytehive_core::crypto::hash_password(pw)
}

/// Verify a public-link password against a stored argon2 PHC hash.
pub fn verify_password(hash: &str, pw: &str) -> bool {
    bytehive_core::crypto::verify_password(hash, pw).unwrap_or(false)
}

pub fn constant_eq(a: &str, b: &str) -> bool {
    bytehive_core::crypto::constant_eq(a, b)
}

/// Lowercase blake3 hex digest of raw file bytes.
pub fn content_hash(bytes: &[u8]) -> String {
    blake3::hash(bytes).to_hex().to_string()
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
#[path = "../tests/unit/unit_test_crypto.rs"]
mod unit_crypto_tests;
