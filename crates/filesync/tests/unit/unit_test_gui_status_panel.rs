use super::fmt_bytes;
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
fn view_disconnected_not_paused_does_not_panic() {
    let _ = super::view(&SyncSnapshot::default(), false);
}

#[test]
fn view_paused_does_not_panic() {
    let mut snap = SyncSnapshot::default();
    snap.status = ConnectionStatus::Paused;
    let _ = super::view(&snap, true);
}

#[test]
fn view_initial_sync_no_total_does_not_panic() {
    let mut snap = SyncSnapshot::default();
    snap.status = ConnectionStatus::InitialSync;
    snap.transfer_total = 0;
    let _ = super::view(&snap, false);
}

#[test]
fn view_syncing_no_total_does_not_panic() {
    let mut snap = SyncSnapshot::default();
    snap.status = ConnectionStatus::Syncing;
    snap.transfer_total = 0;
    snap.files_received = 3;
    snap.bytes_received = 4096;
    let _ = super::view(&snap, false);
}

#[test]
fn view_initial_sync_with_total_does_not_panic() {
    let mut snap = SyncSnapshot::default();
    snap.status = ConnectionStatus::InitialSync;
    snap.transfer_total = 10_000;
    snap.bytes_sent = 3_000;
    snap.bytes_received = 500;
    let _ = super::view(&snap, false);
}

#[test]
fn view_initial_sync_fully_transferred_does_not_panic() {
    let mut snap = SyncSnapshot::default();
    snap.status = ConnectionStatus::InitialSync;
    snap.transfer_total = 1_000;
    snap.bytes_sent = 1_000;
    let _ = super::view(&snap, false);
}

#[test]
fn view_idle_does_not_panic() {
    let mut snap = SyncSnapshot::default();
    snap.status = ConnectionStatus::Idle;
    let _ = super::view(&snap, false);
}

#[test]
fn view_connecting_does_not_panic() {
    let mut snap = SyncSnapshot::default();
    snap.status = ConnectionStatus::Connecting;
    let _ = super::view(&snap, false);
}

#[test]
fn view_error_does_not_panic() {
    let mut snap = SyncSnapshot::default();
    snap.status = ConnectionStatus::Error("connection refused".into());
    let _ = super::view(&snap, false);
}

#[test]
fn view_awaiting_approval_does_not_panic() {
    let mut snap = SyncSnapshot::default();
    snap.status = ConnectionStatus::AwaitingApproval;
    let _ = super::view(&snap, false);
}
