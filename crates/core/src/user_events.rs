//! Share-ACL-scoped user event filtering for the `/api/events` SSE stream.
//!
//! Non-admin web users receive live mutation events only for shares and
//! share-relative paths they can read. Metadata/grant events are reduced to a
//! sanitized `{"share_id": ...}` refresh signal so absolute paths, names and
//! principals never leak.

use crate::bus::BusMessage;
use crate::safefs::RelPath;
use crate::shares::ShareStore;
use crate::users::AuthContext;
use serde_json::{json, Map, Value};

/// Per-connection bus queue depth for user SSE streams. Larger than the
/// admin/core stream so bursts of file events don't drop refreshes for users.
pub const USER_EVENTS_QUEUE_DEPTH: usize = 2048;

/// Filter a bus message for a non-admin user.
///
/// Returns the safe payload to forward, or `None` when the caller must not
/// see the event. Share metadata and grant events are sanitized down to only
/// the share id; content events are forwarded verbatim only when every
/// referenced share-relative path is readable by `auth`.
pub fn visible_share_event(
    shares: &ShareStore,
    auth: &AuthContext,
    msg: &BusMessage,
) -> Option<Value> {
    if msg.topic == "filebrowser.download" {
        return None;
    }
    let payload = msg.payload.as_object()?;
    let share_id = payload.get("share_id")?.as_str()?;
    if share_id.trim().is_empty() {
        return None;
    }

    let share_exists = shares.get_share(share_id).is_some();
    if !share_exists {
        // Deleted shares are no longer in the store: still notify clients
        // about a deleted share (sanitized), but ignore everything else
        // (e.g. notes local-mode events with share_id "local").
        if msg.topic == "share.deleted" {
            return Some(json!({ "share_id": share_id }));
        }
        return None;
    }

    if is_share_meta_topic(&msg.topic) {
        let can_read_share = shares.root_role(auth, share_id).can_read()
            || shares
                .regions_for(auth, share_id)
                .iter()
                .any(|(_, role)| role.can_read());
        let targeted_grant =
            is_grant_topic(&msg.topic) && grant_targets_caller(payload, auth);
        if can_read_share || targeted_grant {
            return Some(json!({ "share_id": share_id }));
        }
        return None;
    }

    let candidates = candidate_paths(payload)?;
    for raw in &candidates {
        let rel = RelPath::parse(raw).ok()?;
        if !shares.role_at(auth, share_id, &rel).can_read() {
            return None;
        }
    }
    Some(msg.payload.clone())
}

fn is_share_meta_topic(topic: &str) -> bool {
    matches!(
        topic,
        "share.created" | "share.deleted" | "grant_added" | "grant_revoked"
    ) || topic.starts_with("security.share.")
}

fn is_grant_topic(topic: &str) -> bool {
    matches!(topic, "grant_added" | "grant_revoked")
}

fn grant_targets_caller(payload: &Map<String, Value>, auth: &AuthContext) -> bool {
    let Some(principal_type) = payload.get("principal_type").and_then(Value::as_str) else {
        return false;
    };
    let Some(principal) = payload.get("principal").and_then(Value::as_str) else {
        return false;
    };
    match principal_type {
        "user" => principal == auth.username,
        "group" => auth.groups.iter().any(|g| g == principal),
        _ => false,
    }
}

fn candidate_paths(payload: &Map<String, Value>) -> Option<Vec<String>> {
    if payload.contains_key("share_path") {
        // Notes events carry a share-relative `share_path`; their `path` /
        // `old_path` are notes-relative and must be ignored.
        let share_path = payload.get("share_path").and_then(Value::as_str)?;
        if share_path.is_empty() {
            return None;
        }
        let mut paths = vec![share_path.to_string()];
        if let Some(old) = payload.get("old_share_path") {
            if let Some(old) = old.as_str() {
                if !old.is_empty() && old != share_path {
                    paths.push(old.to_string());
                }
            } else if !old.is_null() {
                return None;
            }
        }
        return Some(paths);
    }

    let mut paths: Vec<String> = Vec::new();
    let mut push = |raw: &str| {
        if raw.is_empty() {
            return;
        }
        if !paths.iter().any(|existing| existing == raw) {
            paths.push(raw.to_string());
        }
    };
    // When a structured `paths` array is present (batch delete/copy), prefer
    // it and ignore the legacy comma-joined `path` summary so restricted
    // viewers don't fail closed on a joined string spanning directories.
    let mut saw_paths_array = false;
    if let Some(arr) = payload.get("paths").and_then(Value::as_array) {
        for value in arr {
            if let Some(raw) = value.as_str() {
                if !raw.is_empty() {
                    saw_paths_array = true;
                    push(raw);
                }
            }
        }
    }
    let keys: &[&str] = if saw_paths_array {
        &["from", "to", "old_path", "new_path"]
    } else {
        &["path", "from", "to", "old_path", "new_path"]
    };
    for key in keys {
        if let Some(raw) = payload.get(*key).and_then(Value::as_str) {
            push(raw);
        }
    }
    if paths.is_empty() {
        return None;
    }
    Some(paths)
}

#[cfg(test)]
#[path = "../tests/unit/unit_test_user_events.rs"]
mod tests;
