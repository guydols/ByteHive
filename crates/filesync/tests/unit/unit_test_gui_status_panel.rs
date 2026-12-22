use super::{fmt_bytes, progress_detail, progress_fraction, progress_percent};
use crate::gui::state::{ConnectionStatus, SyncSnapshot};

#[test]
fn fmt_bytes_zero() {
    assert_eq!(fmt_bytes(0), "0 B");
}

#[test]
fn fmt_bytes_1023_is_bytes() {
    assert_eq!(fmt_bytes(1_023), "1023 B");
}

#[test]
fn fmt_bytes_exactly_1kib() {
    assert_eq!(fmt_bytes(1_024), "1.0 KiB");
}

#[test]
fn fmt_bytes_1536_is_1_5kib() {
    assert_eq!(fmt_bytes(1_536), "1.5 KiB");
}

#[test]
fn fmt_bytes_exactly_1mib() {
    assert_eq!(fmt_bytes(1_048_576), "1.0 MiB");
}

#[test]
fn fmt_bytes_1_5mib() {
    assert_eq!(fmt_bytes(1_572_864), "1.5 MiB");
}

#[test]
fn fmt_bytes_exactly_1gib() {
    assert_eq!(fmt_bytes(1_073_741_824), "1.00 GiB");
}

#[test]
fn fmt_bytes_2gib() {
    assert_eq!(fmt_bytes(2_147_483_648), "2.00 GiB");
}

#[test]
fn view_idle_returns_none() {
    let mut snap = SyncSnapshot::default();
    snap.status = ConnectionStatus::Idle;
    assert!(super::view(&snap).is_none());
}

#[test]
fn view_returns_none_for_non_transfer_states() {
    for status in [
        ConnectionStatus::Disconnected,
        ConnectionStatus::Connecting,
        ConnectionStatus::Idle,
        ConnectionStatus::Paused,
        ConnectionStatus::AwaitingApproval,
        ConnectionStatus::Error("connection refused".into()),
        ConnectionStatus::Error(String::new()),
    ] {
        let mut snap = SyncSnapshot::default();
        snap.status = status;
        assert!(
            super::view(&snap).is_none(),
            "status {:?} must not render a progress strip",
            snap.status
        );
    }
}

#[test]
fn view_initial_sync_renders_progress_strip() {
    let mut snap = SyncSnapshot::default();
    snap.status = ConnectionStatus::InitialSync;
    snap.transfer_total = 0;
    assert!(super::view(&snap).is_some());
}

#[test]
fn view_syncing_no_total_renders_progress_strip() {
    let mut snap = SyncSnapshot::default();
    snap.status = ConnectionStatus::Syncing;
    snap.transfer_total = 0;
    snap.files_received = 3;
    snap.bytes_received = 4096;
    assert!(super::view(&snap).is_some());
}

#[test]
fn view_initial_sync_with_total_renders_progress_strip() {
    let mut snap = SyncSnapshot::default();
    snap.status = ConnectionStatus::InitialSync;
    snap.transfer_total = 10_000;
    snap.transfer_done = 3_000;
    snap.bytes_sent = 3_000;
    snap.bytes_received = 500;
    assert!(super::view(&snap).is_some());
}

#[test]
fn view_initial_sync_fully_transferred_renders_progress_strip() {
    let mut snap = SyncSnapshot::default();
    snap.status = ConnectionStatus::InitialSync;
    snap.transfer_total = 1_000;
    snap.transfer_done = 1_000;
    assert!(super::view(&snap).is_some());
}

#[test]
fn view_syncing_renders_progress_strip() {
    let mut snap = SyncSnapshot::default();
    snap.status = ConnectionStatus::Syncing;
    snap.transfer_total = 1_000;
    snap.transfer_done = 420;
    assert!(super::view(&snap).is_some());
}

#[test]
fn progress_percent_is_none_without_a_total() {
    assert_eq!(progress_percent(0, 0), None);
    assert_eq!(progress_percent(512, 0), None);
}

#[test]
fn progress_percent_uses_done_over_total() {
    assert_eq!(progress_percent(0, 1_000), Some(0));
    assert_eq!(progress_percent(250, 1_000), Some(25));
    assert_eq!(progress_percent(1_000, 1_000), Some(100));
}

#[test]
fn progress_percent_is_clamped_to_100() {
    assert_eq!(progress_percent(1_500, 1_000), Some(100));
}

#[test]
fn progress_detail_uses_transfer_done_not_cumulative_counters() {
    let mut snap = SyncSnapshot::default();
    snap.status = ConnectionStatus::Syncing;
    snap.files_sent = 5;
    snap.files_received = 2;
    snap.bytes_sent = 10_000_000;
    snap.bytes_received = 10_000_000;
    snap.transfer_total = 1_024;
    snap.transfer_done = 256;

    let detail = progress_detail(&snap);
    assert_eq!(detail, "7 file(s) \u{b7} 256 B (25%)");
    assert!(!detail.contains("MiB"), "must not use cumulative bytes");
}

#[test]
fn progress_detail_without_total_shows_transfer_done_bytes() {
    let mut snap = SyncSnapshot::default();
    snap.status = ConnectionStatus::Syncing;
    snap.files_received = 3;
    snap.bytes_sent = 5_000_000;
    snap.bytes_received = 5_000_000;
    snap.transfer_total = 0;
    snap.transfer_done = 512;

    assert_eq!(progress_detail(&snap), "3 file(s) \u{b7} 512 B transferred");
}

#[test]
fn progress_fraction_uses_transfer_done() {
    let mut snap = SyncSnapshot::default();
    snap.transfer_total = 1_000;
    snap.transfer_done = 250;
    snap.bytes_sent = 999_999;
    snap.bytes_received = 999_999;
    let fraction = progress_fraction(&snap);
    assert!((fraction - 0.25).abs() < 1e-6, "got {fraction}");
}

#[test]
fn progress_fraction_falls_back_when_total_is_unknown() {
    let mut snap = SyncSnapshot::default();
    snap.transfer_total = 0;
    snap.transfer_done = 128;
    assert_eq!(progress_fraction(&snap), 0.5);
}
