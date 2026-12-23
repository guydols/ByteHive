use super::*;
use crate::config::{FrameworkConfig, GrantDef, ShareDef};
use crate::users::{AuthContext, AuthMethod, GROUP_ADMIN};
use serde_json::{json, Value};
use std::sync::Arc;

const SID: &str = "share-1";

fn auth(username: &str, groups: &[&str]) -> AuthContext {
    AuthContext {
        username: username.into(),
        display_name: username.into(),
        groups: groups.iter().map(|g| g.to_string()).collect(),
        method: AuthMethod::DevMode,
    }
}

fn grant(principal_type: &str, principal: &str, role: &str, prefix: &str) -> GrantDef {
    GrantDef {
        share_id: SID.into(),
        principal_type: principal_type.into(),
        principal: principal.into(),
        role: role.into(),
        prefix: prefix.into(),
    }
}

fn store() -> Arc<ShareStore> {
    let cfg = FrameworkConfig {
        shares: vec![ShareDef {
            id: SID.into(),
            name: "Secret Team Docs".into(),
            path: "/srv/very-secret/absolute/team-docs".into(),
            owner: "owner".into(),
        }],
        grants: vec![
            grant("user", "alice", "viewer", "team"),
            grant("user", "bob", "editor", ""),
            grant("group", "devs", "viewer", "shared"),
        ],
        ..Default::default()
    };
    ShareStore::from_config(&cfg, None)
}

fn msg(topic: &str, payload: Value) -> BusMessage {
    BusMessage {
        id: 7,
        source: "unit".into(),
        topic: topic.into(),
        payload,
        timestamp_ms: 1_700_000_000_000,
    }
}

fn vis(shares: &ShareStore, auth: &AuthContext, topic: &str, payload: Value) -> Option<Value> {
    visible_share_event(shares, auth, &msg(topic, payload))
}

#[test]
fn owner_and_admin_see_original_content_payload() {
    let shares = store();
    let payload = json!({
        "share_id": SID,
        "path": "private/deep/file.txt",
        "actor": "owner",
        "extra": 7,
    });
    assert_eq!(
        vis(&shares, &auth("owner", &[]), "filebrowser.upload", payload.clone()),
        Some(payload.clone())
    );
    assert_eq!(
        vis(&shares, &auth("root", &[GROUP_ADMIN]), "filebrowser.upload", payload.clone()),
        Some(payload)
    );
}

#[test]
fn prefix_granted_viewer_sees_inside_grant_not_sibling() {
    let shares = store();
    let alice = auth("alice", &[]);
    let inside = json!({"share_id": SID, "path": "team/readme.md"});
    assert_eq!(
        vis(&shares, &alice, "filebrowser.upload", inside.clone()),
        Some(inside)
    );
    let sibling = json!({"share_id": SID, "path": "other/readme.md"});
    assert_eq!(vis(&shares, &alice, "filebrowser.upload", sibling), None);
    let lookalike = json!({"share_id": SID, "path": "team-secret/x.txt"});
    assert_eq!(vis(&shares, &alice, "filebrowser.upload", lookalike), None);

    let root_editor = json!({"share_id": SID, "path": "other/private.txt"});
    assert_eq!(
        vis(&shares, &auth("bob", &[]), "filebrowser.upload", root_editor.clone()),
        Some(root_editor)
    );

    let shared = json!({"share_id": SID, "path": "shared/doc.md"});
    let dev = auth("dana", &["devs"]);
    assert_eq!(
        vis(&shares, &dev, "filebrowser.upload", shared.clone()),
        Some(shared)
    );
    let not_shared = json!({"share_id": SID, "path": "elsewhere/doc.md"});
    assert_eq!(vis(&shares, &dev, "filebrowser.upload", not_shared), None);
}

#[test]
fn rename_requires_both_from_and_to_readable() {
    let shares = store();
    let alice = auth("alice", &[]);

    let ok = json!({"share_id": SID, "from": "team/a.txt", "to": "team/b.txt", "path": "team/b.txt"});
    assert_eq!(
        vis(&shares, &alice, "filebrowser.rename", ok.clone()),
        Some(ok)
    );
    let bad_to = json!({"share_id": SID, "from": "team/a.txt", "to": "other/b.txt", "path": "team/b.txt"});
    assert_eq!(vis(&shares, &alice, "filebrowser.rename", bad_to), None);
    let bad_from = json!({"share_id": SID, "from": "other/a.txt", "to": "team/b.txt"});
    assert_eq!(vis(&shares, &alice, "filebrowser.rename", bad_from), None);

    let filesync_bad = json!({"share_id": SID, "from": "team/a.txt", "to": "other/b.txt", "node": "n1"});
    assert_eq!(
        vis(&shares, &alice, "filesync.file_renamed", filesync_bad),
        None
    );
    let filesync_ok = json!({"share_id": SID, "from": "team/a.txt", "to": "team/sub/b.txt", "node": "n1"});
    assert_eq!(
        vis(&shares, &alice, "filesync.file_renamed", filesync_ok.clone()),
        Some(filesync_ok)
    );
}

#[test]
fn notes_events_use_share_path_and_ignore_notes_relative_paths() {
    let shares = store();
    let alice = auth("alice", &[]);

    let ev = json!({
        "share_id": SID,
        "share_path": "team/notes/doc.md",
        "old_share_path": "team/notes/old.md",
        "path": "other/folder/markdown/secret.md",
        "old_path": "other/secret-old.md",
    });
    assert_eq!(
        vis(&shares, &alice, "notes.renamed", ev.clone()),
        Some(ev)
    );

    let created = json!({
        "share_id": SID,
        "share_path": "team/notes/new.md",
        "path": "other/relative/unreadable.md",
    });
    assert_eq!(
        vis(&shares, &alice, "notes.created", created.clone()),
        Some(created)
    );

    let old_unreadable = json!({
        "share_id": SID,
        "share_path": "team/notes/doc.md",
        "old_share_path": "other/old.md",
        "path": "team/ignored.md",
    });
    assert_eq!(
        vis(&shares, &alice, "notes.renamed", old_unreadable),
        None
    );

    let share_unreadable = json!({
        "share_id": SID,
        "share_path": "other/doc.md",
        "path": "team/ignored.md",
    });
    assert_eq!(
        vis(&shares, &alice, "notes.updated", share_unreadable),
        None
    );
}

#[test]
fn share_metadata_is_sanitized_to_share_id_only() {
    let shares = store();
    let expected = json!({"share_id": SID});
    let owner_payload = json!({
        "share_id": SID,
        "id": SID,
        "name": "Secret Team Docs",
        "path": "/srv/very-secret/absolute/team-docs",
        "owner": "owner",
        "actor": "admin",
    });

    for topic in [
        "share.created",
        "grant_added",
        "grant_revoked",
        "security.share.created",
    ] {
        let got = vis(&shares, &auth("owner", &[]), topic, owner_payload.clone())
            .unwrap_or_else(|| panic!("owner should see {topic}"));
        assert_eq!(got, expected, "{topic}");
    }

    let deleted = vis(
        &shares,
        &auth("alice", &[]),
        "share.deleted",
        owner_payload,
    )
    .expect("prefix-granted viewer can read the share");
    assert_eq!(deleted, expected);
    let text = serde_json::to_string(&deleted).unwrap();
    assert!(!text.contains("/srv"), "{text}");
    assert!(!text.contains("Secret Team Docs"), "{text}");

    let grant_payload = json!({
        "share_id": SID,
        "principal_type": "user",
        "principal": "someone",
        "role": "viewer",
        "prefix": "team/secret",
    });
    assert_eq!(
        vis(&shares, &auth("alice", &[]), "grant_added", grant_payload.clone()),
        Some(expected.clone())
    );
    let sec = vis(
        &shares,
        &auth("alice", &[]),
        "security.share.created",
        json!({
            "share_id": SID,
            "prefix": "team",
            "path": "/srv/very-secret/absolute/team-docs/x",
            "name": "link-name",
        }),
    )
    .expect("reader sees sanitized security.share event");
    assert_eq!(sec, expected);
    let sec_text = serde_json::to_string(&sec).unwrap();
    assert!(!sec_text.contains("/srv"), "{sec_text}");
    assert!(!sec_text.contains("link-name"), "{sec_text}");

    let carol = auth("carol", &[]);
    for topic in [
        "share.created",
        "security.share.created",
        "grant_added",
        "grant_revoked",
    ] {
        assert_eq!(
            vis(&shares, &carol, topic, grant_payload.clone()),
            None,
            "unrelated user must not see {topic}"
        );
    }
}

#[test]
fn grant_events_targeting_caller_are_visible_without_remaining_access() {
    let shares = store();
    let dave = auth("dave", &[]);
    let expected = json!({"share_id": SID});

    let revoked = json!({
        "share_id": SID,
        "principal_type": "user",
        "principal": "dave",
        "role": "viewer",
        "prefix": "team",
    });
    assert_eq!(
        vis(&shares, &dave, "grant_revoked", revoked.clone()),
        Some(expected.clone())
    );
    assert_eq!(
        vis(&shares, &dave, "grant_added", revoked),
        Some(expected.clone())
    );

    let carol = auth("carol", &[]);
    let other_user = json!({
        "share_id": SID,
        "principal_type": "user",
        "principal": "dave",
        "role": "viewer",
    });
    assert_eq!(
        vis(&shares, &carol, "grant_revoked", other_user),
        None
    );

    let erin = auth("erin", &["ops"]);
    let group_revoked = json!({
        "share_id": SID,
        "principal_type": "group",
        "principal": "ops",
        "role": "viewer",
    });
    assert_eq!(
        vis(&shares, &erin, "grant_revoked", group_revoked.clone()),
        Some(expected)
    );
    assert_eq!(
        vis(&shares, &auth("frank", &["other"]), "grant_revoked", group_revoked),
        None
    );
}

#[test]
fn download_ignored_and_unknown_shares_only_forward_share_deleted() {
    let shares = store();
    let owner = auth("owner", &[]);

    let download = json!({"share_id": SID, "path": "team/readme.md"});
    assert_eq!(
        vis(&shares, &owner, "filebrowser.download", download),
        None
    );

    let ghost_deleted = json!({
        "share_id": "ghost",
        "name": "Gone",
        "path": "/srv/secret",
    });
    assert_eq!(
        vis(&shares, &auth("anyone", &[]), "share.deleted", ghost_deleted),
        Some(json!({"share_id": "ghost"}))
    );

    for topic in [
        "share.created",
        "security.share.created",
        "grant_added",
        "grant_revoked",
        "filebrowser.upload",
        "notes.created",
    ] {
        let payload = json!({
            "share_id": "ghost",
            "path": "team/a.txt",
            "name": "Gone",
        });
        assert_eq!(
            vis(&shares, &owner, topic, payload),
            None,
            "unknown-share {topic} must not be forwarded"
        );
    }

    // Notes local-mode events use the synthetic share_id "local".
    assert_eq!(
        vis(
            &shares,
            &owner,
            "notes.created",
            json!({"share_id": "local", "path": "note.md"})
        ),
        None
    );

    assert_eq!(
        vis(&shares, &owner, "filebrowser.upload", json!({"path": "team/a.txt"})),
        None
    );
    assert_eq!(
        vis(&shares, &owner, "filebrowser.upload", json!(null)),
        None
    );
    assert_eq!(
        vis(&shares, &owner, "filebrowser.upload", json!({"share_id": ""})),
        None
    );
    assert_eq!(
        vis(
            &shares,
            &owner,
            "filebrowser.upload",
            json!({"share_id": 7, "path": "team/a.txt"})
        ),
        None
    );
}

#[test]
fn future_topic_with_readable_paths_is_forwarded() {
    let shares = store();
    let alice = auth("alice", &[]);

    let single = json!({
        "share_id": SID,
        "path": "team/widget.txt",
        "future_field": {"a": 1},
    });
    assert_eq!(
        vis(&shares, &alice, "acme.widget.moved", single.clone()),
        Some(single)
    );

    let multi = json!({
        "share_id": SID,
        "paths": ["team/a.txt", 123, null, "team/b.txt", "team/a.txt"],
    });
    assert_eq!(
        vis(&shares, &alice, "acme.batch.done", multi.clone()),
        Some(multi)
    );

    let mixed = json!({
        "share_id": SID,
        "paths": ["team/a.txt", "other/b.txt"],
    });
    assert_eq!(vis(&shares, &alice, "acme.batch.done", mixed), None);

    let alt_keys = json!({
        "share_id": SID,
        "old_path": "team/old.txt",
        "new_path": "team/new.txt",
    });
    assert_eq!(
        vis(&shares, &alice, "acme.renamed", alt_keys.clone()),
        Some(alt_keys)
    );
    let bad_alt = json!({
        "share_id": SID,
        "old_path": "team/old.txt",
        "new_path": "other/new.txt",
    });
    assert_eq!(vis(&shares, &alice, "acme.renamed", bad_alt), None);

    assert_eq!(
        vis(
            &shares,
            &alice,
            "acme.ping",
            json!({"share_id": SID, "actor": "x"})
        ),
        None
    );

    let traversal = json!({"share_id": SID, "path": "../team/a.txt"});
    assert_eq!(vis(&shares, &alice, "acme.bad", traversal), None);
    let absolute = json!({"share_id": SID, "path": "/team/a.txt"});
    assert_eq!(vis(&shares, &alice, "acme.bad", absolute), None);
}

#[test]
fn structured_paths_array_takes_precedence_over_joined_path() {
    let shares = store();
    let alice = auth("alice", &[]);

    // Batch delete carries both `paths` and a comma-joined legacy `path`
    // summary. The joined string is not a valid share path; the structured
    // array is what ACL filtering must use.
    let batch = json!({
        "share_id": SID,
        "path": "team/a.txt,team/b.txt",
        "paths": ["team/a.txt", "team/b.txt"],
        "count": 2,
    });
    assert_eq!(
        vis(&shares, &alice, "filebrowser.delete", batch.clone()),
        Some(batch)
    );

    // A readable legacy `path` must not rescue an unreadable structured entry.
    let mixed = json!({
        "share_id": SID,
        "path": "team/a.txt",
        "paths": ["team/a.txt", "other/b.txt"],
    });
    assert_eq!(vis(&shares, &alice, "filebrowser.delete", mixed), None);

    // An empty/ignored `paths` array falls back to the plain `path` field.
    let fallback = json!({
        "share_id": SID,
        "path": "team/a.txt",
        "paths": [],
    });
    assert_eq!(
        vis(&shares, &alice, "filebrowser.delete", fallback.clone()),
        Some(fallback)
    );
}
