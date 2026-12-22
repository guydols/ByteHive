use super::view;
use crate::gui::state::{ShareStatusItem, ShareStatusKind};

fn share_item(can_adopt: bool, can_retry: bool) -> ShareStatusItem {
    ShareStatusItem {
        name: "Docs".into(),
        local: "/tmp/docs".into(),
        share_id: "s1".into(),
        kind: ShareStatusKind::Online,
        status_label: "Connected".into(),
        local_only: 0,
        adopt_requested: false,
        can_adopt,
        can_retry,
    }
}

#[test]
fn view_without_share_idle_does_not_panic() {
    let _ = view(None, false);
}

#[test]
fn view_without_share_paused_does_not_panic() {
    let _ = view(None, true);
}

#[test]
fn view_with_online_share_does_not_panic() {
    let item = share_item(false, false);
    let _ = view(Some(&item), false);
}

#[test]
fn view_with_adopt_and_retry_actions_does_not_panic() {
    let item = share_item(true, true);
    let _ = view(Some(&item), false);
    let _ = view(Some(&item), true);
}

#[test]
fn view_with_needs_adopt_and_error_share_does_not_panic() {
    let mut item = share_item(true, false);
    item.kind = ShareStatusKind::NeedsAdopt;
    let _ = view(Some(&item), false);

    let mut error_item = share_item(false, true);
    error_item.kind = ShareStatusKind::HardError;
    error_item.status_label = "Error".into();
    let _ = view(Some(&error_item), false);
}
