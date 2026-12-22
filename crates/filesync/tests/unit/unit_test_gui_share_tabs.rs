use super::{compact_status_label, view, ShareTab};
use crate::gui::state::{ShareStatusItem, ShareStatusKind};

#[test]
fn view_empty_tabs_does_not_panic() {
    let _ = view(&[], "");
}

#[test]
fn view_single_active_tab_does_not_panic() {
    let tabs = vec![ShareTab {
        name: "Docs".into(),
        kind: ShareStatusKind::Online,
        local_only: 0,
    }];
    let _ = view(&tabs, "Docs");
}

#[test]
fn view_multiple_tabs_and_statuses_does_not_panic() {
    let kinds = [
        ShareStatusKind::Connecting,
        ShareStatusKind::Online,
        ShareStatusKind::Offline,
        ShareStatusKind::NeedsAdopt,
        ShareStatusKind::Revoked,
        ShareStatusKind::HardError,
        ShareStatusKind::ReadOnly,
        ShareStatusKind::Detached,
        ShareStatusKind::LocalOnly,
        ShareStatusKind::WaitingAdmin,
    ];
    let tabs: Vec<ShareTab> = kinds
        .into_iter()
        .enumerate()
        .map(|(i, kind)| ShareTab {
            name: format!("Share {i}"),
            kind,
            local_only: i,
        })
        .collect();
    let _ = view(&tabs, "Share 4");
    let _ = view(&tabs, "Unknown");
}

#[test]
fn pending_and_from_status_build_tabs() {
    let pending = ShareTab::pending("Docs");
    assert_eq!(pending.name, "Docs");
    assert_eq!(pending.kind, ShareStatusKind::Connecting);
    assert_eq!(pending.local_only, 0);

    let item = ShareStatusItem {
        name: "Media".into(),
        local: "/tmp/media".into(),
        share_id: "s2".into(),
        kind: ShareStatusKind::NeedsAdopt,
        status_label: "Offline — needs Adopt".into(),
        local_only: 2,
        adopt_requested: false,
        can_adopt: true,
        can_retry: true,
    };
    let tab = ShareTab::from_status(&item);
    assert_eq!(tab.name, "Media");
    assert_eq!(tab.kind, ShareStatusKind::NeedsAdopt);
    assert_eq!(tab.local_only, 2);
}

#[test]
fn compact_status_labels_cover_all_kinds() {
    assert_eq!(
        compact_status_label(&ShareStatusKind::Connecting),
        "Connecting"
    );
    assert_eq!(compact_status_label(&ShareStatusKind::Online), "Connected");
    assert_eq!(compact_status_label(&ShareStatusKind::Offline), "Offline");
    assert_eq!(
        compact_status_label(&ShareStatusKind::NeedsAdopt),
        "Needs adopt"
    );
    assert_eq!(compact_status_label(&ShareStatusKind::Revoked), "Revoked");
    assert_eq!(compact_status_label(&ShareStatusKind::HardError), "Error");
    assert_eq!(
        compact_status_label(&ShareStatusKind::ReadOnly),
        "Read-only"
    );
    assert_eq!(compact_status_label(&ShareStatusKind::Detached), "Detached");
    assert_eq!(
        compact_status_label(&ShareStatusKind::LocalOnly),
        "Local-only"
    );
    assert_eq!(
        compact_status_label(&ShareStatusKind::WaitingAdmin),
        "Waiting"
    );
}
