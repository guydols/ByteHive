use crate::crypto::{now_ms, verify_password};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;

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
    /// Stable creator identity: user UUID, `label:<username>` for a
    /// non-user principal while users exist, or empty for legacy links /
    /// setups without a populated user store.
    #[serde(default)]
    pub created_user_id: String,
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

/// Path-component boundary match for normalized root-relative paths (no
/// leading or trailing `/`): equal to `prefix` or a descendant below
/// `prefix/`. A bare prefix such as `foo` does not match `foobar`.
pub fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if path == prefix {
        return true;
    }
    path.strip_prefix(prefix)
        .map(|rest| rest.starts_with('/'))
        .unwrap_or(false)
}

fn path_basename(path: &str) -> String {
    path.rsplit('/').next().unwrap_or("").to_string()
}

/// Rewrite public links for `share_id` after a rename from `from` to `to`
/// (normalized root-relative paths). Exact and descendant links move; prefix
/// is kept equal to path and name tracks the new basename. Unchanged links and
/// links of other shares are untouched. Returns the updated links.
pub fn transform_links_for_rename(
    map: &mut HashMap<String, PublicLink>,
    share_id: &str,
    from: &str,
    to: &str,
) -> Vec<PublicLink> {
    let mut keys: Vec<String> = map.keys().cloned().collect();
    keys.sort();
    let mut changed = Vec::new();
    for key in keys {
        let Some(link) = map.get_mut(&key) else {
            continue;
        };
        if link.share_id != share_id {
            continue;
        }
        let new_path = if link.path == from {
            to.to_string()
        } else if let Some(rest) = link.path.strip_prefix(from) {
            if let Some(suffix) = rest.strip_prefix('/') {
                if to.is_empty() {
                    suffix.to_string()
                } else {
                    format!("{to}/{suffix}")
                }
            } else {
                continue;
            }
        } else {
            continue;
        };
        let new_name = path_basename(&new_path);
        if link.path == new_path && link.prefix == new_path && link.name == new_name {
            continue;
        }
        link.path = new_path.clone();
        link.prefix = new_path;
        link.name = new_name;
        changed.push(link.clone());
    }
    changed
}

/// Remove links for `share_id` whose path equals or is under any prefix in
/// `prefixes` (normalized root-relative strings), returning the removed links.
pub fn revoke_links_under(
    map: &mut HashMap<String, PublicLink>,
    share_id: &str,
    prefixes: &[String],
) -> Vec<PublicLink> {
    if prefixes.is_empty() {
        return Vec::new();
    }
    let mut keys: Vec<String> = map.keys().cloned().collect();
    keys.sort();
    let mut removed = Vec::new();
    for key in keys {
        let should_remove = map
            .get(&key)
            .map(|link| {
                link.share_id == share_id
                    && prefixes
                        .iter()
                        .any(|prefix| path_matches_prefix(&link.path, prefix))
            })
            .unwrap_or(false);
        if should_remove {
            if let Some(link) = map.remove(&key) {
                removed.push(link);
            }
        }
    }
    removed
}

#[cfg(test)]
#[path = "../tests/unit/unit_test_share.rs"]
mod unit_share_tests;
