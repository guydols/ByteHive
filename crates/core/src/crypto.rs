//! Shared password hashing helpers (argon2id) used by both user accounts and
//! public share links.

use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    /// A legacy SHA-256 hex hash (64 hex chars without a `$` prefix).
    LegacyHash,
    /// The stored hash is not a valid argon2 PHC string.
    InvalidFormat,
}

/// Hash a password with argon2id and a fresh random salt, returning a PHC
/// string (`$argon2id$...`).
pub fn hash_password(password: &str) -> String {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .expect("Argon2 hashing failed — OS random source unavailable")
        .to_string()
}

/// Verify a password against a stored argon2 PHC hash. Legacy SHA-256 hashes
/// and malformed strings are reported as distinct errors.
pub fn verify_password(stored_hash: &str, password: &str) -> Result<bool, VerifyError> {
    if is_legacy_sha256(stored_hash) {
        return Err(VerifyError::LegacyHash);
    }
    let parsed = PasswordHash::new(stored_hash).map_err(|_| VerifyError::InvalidFormat)?;
    Ok(Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok())
}

/// Constant-time string comparison for secrets.
pub fn constant_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

fn is_legacy_sha256(s: &str) -> bool {
    s.len() == 64 && !s.starts_with('$') && s.chars().all(|c| c.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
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
}
