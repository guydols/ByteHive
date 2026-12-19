use super::{format_deleted_at, format_size, truncate_path, view};
use crate::gui::state::TrashItem;
use std::collections::HashMap;

fn make_item(id: &str) -> TrashItem {
    TrashItem {
        id: id.into(),
        original_path: format!("docs/{id}.txt"),
        size: 2048,
        deleted_at_ms: 0,
        is_dir: false,
    }
}

#[test]
fn view_empty_trash_does_not_panic() {
    let dests = HashMap::new();
    let _ = view(&[], &dests, None, None);
}

#[test]
fn view_single_item_does_not_panic() {
    let items = vec![make_item("abc")];
    let dests = HashMap::new();
    let _ = view(&items, &dests, None, None);
}

#[test]
fn view_with_error_and_info_does_not_panic() {
    let items = vec![make_item("abc")];
    let dests = HashMap::new();
    let _ = view(
        &items,
        &dests,
        Some("That place already has a file. Pick a different place."),
        Some("Restored."),
    );
}

#[test]
fn view_with_custom_dest_does_not_panic() {
    let items = vec![make_item("abc")];
    let mut dests = HashMap::new();
    dests.insert("abc".to_string(), "restored/copy.txt".to_string());
    let _ = view(&items, &dests, None, None);
}

#[test]
fn truncate_path_short_unchanged() {
    assert_eq!(truncate_path("a.txt", 44), "a.txt");
}

#[test]
fn truncate_path_long_starts_with_ellipsis() {
    let long = "a/very/long/path/that/definitely/exceeds/the/limit/file.txt";
    let out = truncate_path(long, 20);
    assert!(out.starts_with('\u{2026}'));
}

#[test]
fn format_size_units() {
    assert_eq!(format_size(500), "500 B");
    assert_eq!(format_size(2048), "2.0 KB");
    assert_eq!(format_size(5 * 1024 * 1024), "5.0 MB");
}

#[test]
fn format_deleted_at_epoch_is_days_ago() {
    let out = format_deleted_at(0);
    assert!(out.ends_with("ago") || out == "just now");
}

#[test]
fn format_deleted_at_relative_buckets() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    assert_eq!(format_deleted_at(now), "just now");
    assert_eq!(
        format_deleted_at(now.saturating_sub(5 * 60 * 1000)),
        "5m ago"
    );
    assert_eq!(
        format_deleted_at(now.saturating_sub(2 * 3600 * 1000)),
        "2h ago"
    );
    assert_eq!(
        format_deleted_at(now.saturating_sub(3 * 86400 * 1000)),
        "3d ago"
    );
}

#[test]
fn format_size_gigabytes() {
    assert_eq!(format_size(1024 * 1024 * 1024), "1.0 GB");
    assert_eq!(format_size(3 * 1024 * 1024 * 1024), "3.0 GB");
}

#[test]
fn view_folder_item_does_not_panic() {
    let mut item = make_item("dir");
    item.is_dir = true;
    let dests = HashMap::new();
    let _ = view(&[item], &dests, None, None);
}
