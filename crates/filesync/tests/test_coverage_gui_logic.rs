#![cfg(target_os = "linux")]

//! Coverage for non-rendering GUI logic: SyncManager share/trash/engine
//! management and state status-kind mappings.

use bytehive_core::safefs::{write_marker, MarkerState, ShareMarker};
use bytehive_filesync::client::ClientShareStatus;
use bytehive_filesync::exclusions::{ExclusionConfig, Exclusions};
use bytehive_filesync::gui::config::{GuiConfig, GuiShareConfig};
use bytehive_filesync::gui::manager::{refresh_manifest_stats, SyncManager};
use bytehive_filesync::gui::state::{
    new_shared_state, ConnectionStatus, ShareStatusKind, SyncSnapshot,
};
use bytehive_filesync::sync_engine::SyncEngine;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

/// Point `dirs::config_dir()` at a throwaway directory for this test process
/// so manager/start TLS identity files never touch the real user config.
fn isolated_config_env() {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!(
            "bytehive-gui-logic-cfg-{}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);
        std::env::set_var("XDG_CONFIG_HOME", &dir);
        dir
    });
}

fn no_exclusions() -> Arc<Exclusions> {
    Arc::new(Exclusions::compile(&ExclusionConfig::default()))
}

fn bound_local(root: &Path, share_id: &str) {
    fs::create_dir_all(root.join(".bh_filesync")).unwrap();
    write_marker(
        root,
        &ShareMarker {
            share_id: share_id.into(),
            state: MarkerState::Bound,
        },
    )
    .unwrap();
}

fn wait_until(label: &str, timeout: Duration, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if cond() {
            return;
        }
        thread::sleep(Duration::from_millis(25));
    }
    panic!("timed out waiting for {label}");
}

fn share_cfg(name: &str, local: PathBuf) -> GuiShareConfig {
    GuiShareConfig {
        name: name.into(),
        server_addr: "127.0.0.1:1".into(),
        local,
        share_id: "s1".into(),
        adopt: false,
    }
}

// ─── state gaps ──────────────────────────────────────────────────────────────

#[test]
fn share_status_kind_labels_and_client_conversions() {
    let labels = [
        (ShareStatusKind::Connecting, "Connecting…"),
        (ShareStatusKind::Online, "Connected"),
        (ShareStatusKind::Offline, "Offline"),
        (ShareStatusKind::NeedsAdopt, "Offline — needs Adopt"),
        (ShareStatusKind::Revoked, "Revoked"),
        (ShareStatusKind::HardError, "Error"),
        (ShareStatusKind::ReadOnly, "Read-only"),
        (ShareStatusKind::Detached, "Detached"),
        (ShareStatusKind::LocalOnly, "Local-only"),
        (ShareStatusKind::WaitingAdmin, "Waiting for admin"),
    ];
    for (kind, label) in labels {
        assert_eq!(kind.label(), label);
    }

    let cases = [
        (
            ClientShareStatus::Connecting,
            ShareStatusKind::Connecting,
        ),
        (ClientShareStatus::Online, ShareStatusKind::Online),
        (
            ClientShareStatus::Offline("x".into()),
            ShareStatusKind::Offline,
        ),
        (ClientShareStatus::NeedsAdopt, ShareStatusKind::NeedsAdopt),
        (ClientShareStatus::Revoked, ShareStatusKind::Revoked),
        (
            ClientShareStatus::HardError("x".into()),
            ShareStatusKind::HardError,
        ),
        (ClientShareStatus::ReadOnly, ShareStatusKind::ReadOnly),
        (ClientShareStatus::Detached, ShareStatusKind::Detached),
        (ClientShareStatus::LocalOnly, ShareStatusKind::LocalOnly),
        (
            ClientShareStatus::WaitingAdmin {
                hold_id: "h".into(),
                count: 2,
            },
            ShareStatusKind::WaitingAdmin,
        ),
    ];
    for (client, expected) in cases {
        assert_eq!(ShareStatusKind::from(&client), expected);
    }
}

#[test]
fn end_sync_activity_if_quiet_handles_missing_activity_and_non_syncing() {
    let mut snap = SyncSnapshot::default();
    snap.status = ConnectionStatus::Idle;
    snap.last_connected = None;
    snap.end_sync_activity_if_quiet(Duration::from_millis(1));
    assert_eq!(snap.status, ConnectionStatus::Idle);
    assert!(snap.last_connected.is_none());

    let mut snap = SyncSnapshot::default();
    snap.status = ConnectionStatus::Syncing;
    snap.last_activity = None;
    snap.end_sync_activity_if_quiet(Duration::from_millis(1));
    assert_eq!(snap.status, ConnectionStatus::Idle);
    assert!(snap.last_connected.is_some());
}

// ─── manager without engines ─────────────────────────────────────────────────

#[test]
fn manager_without_engines_reports_not_ready() {
    let state = new_shared_state();
    let manager = SyncManager::new(state.clone());
    assert!(manager.engine_handle().is_none());
    assert!(manager.engine_for("Docs").is_none());
    assert!(manager.engine_names().is_empty());
    assert!(!manager.adopt_share("Docs"));
    assert!(!manager.retry_share("Docs"));

    manager.refresh_share_statuses();
    assert!(state.read().shares.is_empty());

    manager.refresh_trash();
    assert!(state.read().trash.is_empty());

    let err = manager.restore_trash_entry("id", None).unwrap_err();
    assert!(err.contains("not ready"), "err: {err}");
    let err = manager.purge_trash_entry("id").unwrap_err();
    assert!(err.contains("not ready"), "err: {err}");
    assert_eq!(manager.empty_trash(), 0);
    assert_eq!(manager.purge_expired_trash(), 0);
}

// ─── manager with a real engine ──────────────────────────────────────────────

#[test]
fn manager_engine_lifecycle_trash_and_manifest_stats() {
    isolated_config_env();
    let tmp = TempDir::new().unwrap();
    let local = tmp.path().join("local");
    bound_local(&local, "s1");
    fs::write(local.join("hello.txt"), b"hello").unwrap();
    fs::create_dir(local.join("sub")).unwrap();
    fs::write(local.join("sub/data.bin"), b"123").unwrap();

    // Direct manifest stats helper counts files/dirs/bytes.
    let engine = Arc::new(SyncEngine::new(local.clone(), "test-node".into(), no_exclusions()));
    engine.scan().unwrap();
    let stats_state = new_shared_state();
    refresh_manifest_stats(&engine, &stats_state);
    {
        let snap = stats_state.read();
        assert_eq!(snap.file_count, 2);
        assert!(snap.dir_count >= 1, "dir_count: {}", snap.dir_count);
        assert_eq!(snap.total_bytes, 8);
        assert!(snap.last_connected.is_some());
    }

    let state = new_shared_state();
    let manager = SyncManager::new(state.clone());
    let cfg = GuiConfig {
        shares: vec![share_cfg("Docs", local.clone())],
        exclude_patterns: vec![],
        exclude_regex: vec![],
        log_level: None,
    };
    manager.start(cfg);

    assert_eq!(manager.engine_names(), vec!["Docs".to_string()]);
    assert!(manager.engine_handle().is_some());
    assert!(manager.engine_for("Docs").is_some());
    assert!(manager.engine_for("Nope").is_none());

    wait_until("share status item", Duration::from_secs(3), || {
        !state.read().shares.is_empty()
    });
    let status_item = state.read().shares[0].clone();
    assert_eq!(status_item.name, "Docs");
    assert!(!status_item.local.is_empty());
    assert_eq!(status_item.share_id, "s1");

    // Unknown share operations are rejected; known share requests log.
    assert!(!manager.adopt_share("Missing"));
    assert!(!manager.retry_share("Missing"));
    assert!(manager.retry_share("Docs"));
    assert!(manager.adopt_share("Docs"));
    wait_until("adopt/retry logs", Duration::from_secs(3), || {
        let logs = state.read().log.entries().join("\n");
        logs.contains("Retry requested") && logs.contains("Adopt requested")
    });

    // Trash operations through the manager.
    fs::write(local.join("trash-a.txt"), b"a").unwrap();
    fs::write(local.join("trash-b.txt"), b"b").unwrap();
    fs::write(local.join("trash-c.txt"), b"c").unwrap();
    let tm = engine.trash_manager();
    tm.move_to_trash_rel(Path::new("trash-a.txt"), "test");
    manager.refresh_trash();
    assert_eq!(state.read().trash.len(), 1);
    let id = state.read().trash[0].id.clone();
    assert_eq!(state.read().trash[0].original_path, "trash-a.txt");

    // Restore an existing entry publishes a log and refreshes the list.
    let restored = manager.restore_trash_entry(&id, None).unwrap();
    assert_eq!(restored.to_string_lossy(), "trash-a.txt");
    assert!(local.join("trash-a.txt").is_file());
    assert!(state.read().trash.is_empty());
    assert!(state
        .read()
        .log
        .entries()
        .iter()
        .any(|l| l.contains("Trash entry restored")));
    // Missing id -> engine error (not the "not ready" path).
    assert!(manager.restore_trash_entry("no-such-id", None).is_err());
    assert!(manager.purge_trash_entry("no-such-id").is_err());

    // Purge a single entry.
    tm.move_to_trash_rel(Path::new("trash-b.txt"), "test");
    manager.refresh_trash();
    let id_b = state.read().trash[0].id.clone();
    manager.purge_trash_entry(&id_b).unwrap();
    assert!(!local.join("trash-b.txt").exists());
    assert!(state
        .read()
        .log
        .entries()
        .iter()
        .any(|l| l.contains("deleted forever")));

    // Empty trash removes remaining entries and logs the count.
    tm.move_to_trash_rel(Path::new("trash-c.txt"), "test");
    manager.refresh_trash();
    let removed = manager.empty_trash();
    assert!(removed >= 1, "removed {removed}");
    assert!(state.read().trash.is_empty());
    assert!(state
        .read()
        .log
        .entries()
        .iter()
        .any(|l| l.contains("Trash emptied")));

    // Expired-trash sweep works (0 when expiry disabled / nothing expired).
    assert_eq!(manager.purge_expired_trash(), 0);

    manager.stop();
    wait_until("manager thread settled", Duration::from_secs(3), || {
        state.read().status != ConnectionStatus::Connecting
    });
}

#[test]
fn manager_started_while_paused_can_stop_cleanly() {
    isolated_config_env();
    let tmp = TempDir::new().unwrap();
    let local = tmp.path().join("local");
    bound_local(&local, "s1");
    let state = new_shared_state();
    let manager = SyncManager::new(state.clone());
    manager.pause();
    assert!(manager.is_paused());
    manager.start(GuiConfig {
        shares: vec![share_cfg("Docs", local)],
        ..Default::default()
    });
    assert_eq!(manager.engine_names(), vec!["Docs".to_string()]);
    // Give the share session loop a moment to observe the paused flag.
    thread::sleep(Duration::from_millis(100));
    manager.resume();
    assert!(!manager.is_paused());
    manager.stop();
    wait_until("paused manager stops", Duration::from_secs(3), || {
        state.read().status == ConnectionStatus::Disconnected
    });
}
