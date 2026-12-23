use crate::crypto::{now_ms, verify_password};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// A public download link. ("Share" now means a sync root/share definition;
/// public links are `PublicLink`.)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PublicLink {
    pub token: String,
    /// Share definition this link belongs to. Legacy links with an empty
    /// `share_id` are ignored/pruned.
    #[serde(default)]
    pub share_id: String,
    /// Prefix (relative path inside the share) this link targets.
    #[serde(default)]
    pub prefix: String,
    pub path: String,
    pub is_dir: bool,
    pub name: String,
    pub password_protected: bool,
    /// Persisted to `<config_dir>/filebrowser_links.json`; never exposed by
    /// the HTTP API (see [`PublicLink::to_public_json`]).
    #[serde(default)]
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

    /// Redacted API view. Never includes `password_hash` (or any hash).
    pub fn to_public_json(&self) -> Value {
        json!({
            "token": self.token,
            "share_id": self.share_id,
            "prefix": self.prefix,
            "path": self.path,
            "is_dir": self.is_dir,
            "name": self.name,
            "password_protected": self.password_protected,
            "expires_ms": self.expires_ms,
            "created_by": self.created_by,
            "created_ms": self.created_ms,
            "download_count": self.download_count,
        })
    }
}

/// Safe-to-log/emit token prefix (never the full token).
pub fn token_prefix(token: &str) -> String {
    token.chars().take(8).collect()
}

#[cfg(test)]
#[path = "../tests/unit/unit_test_share.rs"]
mod unit_share_tests;
