use crate::gui::state::{Conflict, ConflictKind, SideTab, SyncSnapshot, TrashItem};
use std::collections::HashMap;

fn empty_dests() -> HashMap<String, String> {
    HashMap::new()
}

#[test]
fn view_stats_tab_default_snapshot_does_not_panic() {
    let _ = super::view(
        &SyncSnapshot::default(),
        &SideTab::Stats,
        &empty_dests(),
        None,
        None,
    );
}

#[test]
fn view_conflicts_tab_no_conflicts_does_not_panic() {
    let _ = super::view(
        &SyncSnapshot::default(),
        &SideTab::Conflicts,
        &empty_dests(),
        None,
        None,
    );
}

#[test]
fn view_conflicts_tab_with_one_conflict_does_not_panic() {
    let mut snap = SyncSnapshot::default();
    snap.conflicts.push(Conflict {
        id: 1,
        filename: "document.txt".into(),
        folder_path: "/sync/docs".into(),
        local_modified: "2024-01-01".into(),
        remote_modified: "2024-01-02".into(),
        kind: ConflictKind::BothModified,
    });
    let _ = super::view(&snap, &SideTab::Conflicts, &empty_dests(), None, None);
}

#[test]
fn view_conflicts_tab_with_many_conflicts_does_not_panic() {
    let mut snap = SyncSnapshot::default();
    let kinds = [
        ConflictKind::BothModified,
        ConflictKind::LocalOnly,
        ConflictKind::RemoteOnly,
        ConflictKind::BothCreated,
    ];
    for (i, kind) in kinds.into_iter().enumerate() {
        snap.conflicts.push(Conflict {
            id: i,
            filename: format!("file_{i}.txt"),
            folder_path: "/sync".into(),
            local_modified: "t1".into(),
            remote_modified: "t2".into(),
            kind,
        });
    }
    let _ = super::view(&snap, &SideTab::Conflicts, &empty_dests(), None, None);
}

#[test]
fn view_stats_tab_badge_visible_when_conflicts_present_does_not_panic() {
    let mut snap = SyncSnapshot::default();
    snap.conflicts.push(Conflict {
        id: 1,
        filename: "x.txt".into(),
        folder_path: "/sync".into(),
        local_modified: "t1".into(),
        remote_modified: "t2".into(),
        kind: ConflictKind::BothModified,
    });
    let _ = super::view(&snap, &SideTab::Stats, &empty_dests(), None, None);
}

#[test]
fn view_stats_tab_with_populated_snapshot_does_not_panic() {
    let mut snap = SyncSnapshot::default();
    snap.file_count = 1_000;
    snap.dir_count = 50;
    snap.total_bytes = 2_147_483_648;
    snap.bytes_sent = 1_048_576;
    snap.bytes_received = 524_288;
    let _ = super::view(&snap, &SideTab::Stats, &empty_dests(), None, None);
}

#[test]
fn view_trash_tab_empty_does_not_panic() {
    let _ = super::view(
        &SyncSnapshot::default(),
        &SideTab::Trash,
        &empty_dests(),
        None,
        None,
    );
}

#[test]
fn view_trash_tab_with_items_does_not_panic() {
    let mut snap = SyncSnapshot::default();
    snap.trash.push(TrashItem {
        id: "abc".into(),
        original_path: "docs/note.txt".into(),
        size: 120,
        deleted_at_ms: 0,
        is_dir: false,
    });
    let _ = super::view(&snap, &SideTab::Trash, &empty_dests(), None, None);
}

#[test]
fn view_trash_tab_with_error_does_not_panic() {
    let mut snap = SyncSnapshot::default();
    snap.trash.push(TrashItem {
        id: "abc".into(),
        original_path: "docs/note.txt".into(),
        size: 120,
        deleted_at_ms: 0,
        is_dir: false,
    });
    let _ = super::view(
        &snap,
        &SideTab::Trash,
        &empty_dests(),
        Some("That place already has a file."),
        None,
    );
}
