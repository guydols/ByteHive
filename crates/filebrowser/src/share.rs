use crate::crypto::{now_ms, verify_password};
use serde::{Deserialize, Serialize};

/// A public download link. ("Share" now means a sync root/share definition;
/// public links are `PublicLink`.)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicLink {
    pub token: String,
    /// Share definition this link belongs to (`""` for legacy links).
    #[serde(default)]
    pub share_id: String,
    /// Prefix (relative path inside the share) this link targets.
    #[serde(default)]
    pub prefix: String,
    pub path: String,
    pub is_dir: bool,
    pub name: String,
    pub password_protected: bool,
    #[serde(skip)]
    pub password_hash: Option<String>,
    pub expires_ms: Option<u64>,
    pub created_by: String,
    pub created_ms: u64,
    pub download_count: u64,
}

impl PublicLink {
    pub fn is_expired_at(&self, now: u64) -> bool {
        self.expires_ms.map(|e| e < now).unwrap_or(false)
    }

    pub fn is_expired(&self) -> bool {
        self.is_expired_at(now_ms())
    }

    pub fn check_password(&self, provided: &str) -> bool {
        match &self.password_hash {
            None => true,
            Some(hash) => verify_password(hash, provided),
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/unit_test_share.rs"]
mod unit_share_tests;
