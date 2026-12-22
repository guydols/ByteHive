use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytehive_filesync::gui::config::{GuiConfig, GuiShareConfig};
use bytehive_filesync::gui::manager::SyncManager;
use bytehive_filesync::gui::state::{new_shared_state, ConnectionStatus, SharedState};

fn wait_until(label: &str, timeout: Duration, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if cond() {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(cond(), "timed out waiting for {label}");
}

/// Start a hermetic manager with one share whose server address is
/// unreachable, so its worker thread starts and can be torn down by `stop()`.
fn started_manager(state: SharedState, tmp: &tempfile::TempDir) -> SyncManager {
    let local = tmp.path().join("local");
    std::fs::create_dir_all(&local).unwrap();
    let config_root = tmp.path().join("config");
    std::fs::create_dir_all(&config_root).unwrap();
    let cfg = GuiConfig {
        shares: vec![GuiShareConfig {
            name: "Docs".into(),
            server_addr: "127.0.0.1:1".into(),
            local,
            share_id: String::new(),
            adopt: false,
        }],
        ..Default::default()
    };
    let manager = SyncManager::new(state.clone());
    manager.start_with_config_root(cfg, config_root);
    // Wait for the worker thread to actually enter its session loop so the
    // later stop/reset assertions observe a real running worker.
    wait_until("manager worker to start connecting", Duration::from_secs(4), || {
        state
            .read()
            .log
            .entries()
            .iter()
            .any(|e| e.contains("Connecting to"))
    });
    manager
}

fn two_share_cfg(tmp: &tempfile::TempDir) -> GuiConfig {
    let mut shares = Vec::new();
    for name in ["Docs", "Backup"] {
        let local = tmp.path().join(format!("local-{name}"));
        fs::create_dir_all(&local).unwrap();
        shares.push(GuiShareConfig {
            name: name.into(),
            server_addr: "127.0.0.1:1".into(),
            local,
            share_id: String::new(),
            adopt: false,
        });
    }
    GuiConfig {
        shares,
        ..Default::default()
    }
}

// ─── Initial state ────────────────────────────────────────────────────────────

#[test]
fn sync_manager_starts_not_paused() {
    let state = new_shared_state();
    let manager = SyncManager::new(state);
    assert!(!manager.is_paused());
}

#[test]
fn sync_manager_initial_state_is_disconnected() {
    let state = new_shared_state();
    let _manager = SyncManager::new(state.clone());
    assert_eq!(state.read().status, ConnectionStatus::Disconnected);
}

#[test]
fn sync_manager_initial_log_is_empty() {
    let state = new_shared_state();
    let _manager = SyncManager::new(state.clone());
    assert!(state.read().log.entries().is_empty());
}

// ─── pause ────────────────────────────────────────────────────────────────────

#[test]
fn pause_sets_is_paused_to_true() {
    let state = new_shared_state();
    let manager = SyncManager::new(state);
    manager.pause();
    assert!(manager.is_paused());
}

#[test]
fn pause_sets_connection_status_to_paused() {
    let state = new_shared_state();
    let manager = SyncManager::new(state.clone());
    manager.pause();
    assert_eq!(state.read().status, ConnectionStatus::Paused);
}

#[test]
fn pause_writes_a_log_entry() {
    let state = new_shared_state();
    let manager = SyncManager::new(state.clone());
    manager.pause();
    let entries = state.read().log.entries().to_vec();
    assert!(
        !entries.is_empty(),
        "pause should write at least one log entry"
    );
}

#[test]
fn pause_log_entry_mentions_pause() {
    let state = new_shared_state();
    let manager = SyncManager::new(state.clone());
    manager.pause();
    let entries = state.read().log.entries().to_vec();
    let has_pause_message = entries
        .iter()
        .any(|e| e.to_lowercase().contains("pause") || e.to_lowercase().contains("paused"));
    assert!(
        has_pause_message,
        "pause log should mention pausing; got: {:?}",
        entries
    );
}

#[test]
fn pause_called_twice_stays_paused() {
    let state = new_shared_state();
    let manager = SyncManager::new(state);
    manager.pause();
    manager.pause();
    assert!(manager.is_paused());
}

// ─── resume ───────────────────────────────────────────────────────────────────

#[test]
fn resume_after_pause_clears_is_paused() {
    let state = new_shared_state();
    let manager = SyncManager::new(state);
    manager.pause();
    manager.resume();
    assert!(!manager.is_paused());
}

#[test]
fn resume_writes_a_log_entry() {
    let state = new_shared_state();
    let manager = SyncManager::new(state.clone());
    manager.pause();
    let entries_before = state.read().log.entries().len();
    manager.resume();
    let entries_after = state.read().log.entries().len();
    assert!(
        entries_after > entries_before,
        "resume should add at least one log entry"
    );
}

#[test]
fn resume_log_entry_mentions_resume() {
    let state = new_shared_state();
    let manager = SyncManager::new(state.clone());
    manager.pause();
    manager.resume();
    let entries = state.read().log.entries().to_vec();
    let has_resume_message = entries
        .iter()
        .any(|e| e.to_lowercase().contains("resume") || e.to_lowercase().contains("resumed"));
    assert!(
        has_resume_message,
        "resume log should mention resuming; got: {:?}",
        entries
    );
}

#[test]
fn resume_without_prior_pause_does_not_panic() {
    let state = new_shared_state();
    let manager = SyncManager::new(state);
    // Calling resume without a prior pause should be a no-op, not a crash.
    manager.resume();
    assert!(!manager.is_paused());
}

#[test]
fn resume_called_twice_stays_not_paused() {
    let state = new_shared_state();
    let manager = SyncManager::new(state);
    manager.pause();
    manager.resume();
    manager.resume();
    assert!(!manager.is_paused());
}

// ─── Alternating pause / resume ───────────────────────────────────────────────

#[test]
fn alternating_pause_resume_three_cycles() {
    let state = new_shared_state();
    let manager = SyncManager::new(state.clone());
    for _ in 0..3 {
        manager.pause();
        assert!(manager.is_paused());
        assert_eq!(state.read().status, ConnectionStatus::Paused);
        manager.resume();
        assert!(!manager.is_paused());
    }
}

#[test]
fn alternating_pause_resume_accumulates_log_entries() {
    let state = new_shared_state();
    let manager = SyncManager::new(state.clone());
    for _ in 0..3 {
        manager.pause();
        manager.resume();
    }
    // 3 pauses + 3 resumes = at least 6 entries
    let entry_count = state.read().log.entries().len();
    assert!(
        entry_count >= 6,
        "expected at least 6 log entries after 3 pause/resume cycles, got {}",
        entry_count
    );
}

// ─── stop ─────────────────────────────────────────────────────────────────────

#[test]
fn stop_without_threads_leaves_state_observably_unstarted() {
    let state = new_shared_state();
    let manager = SyncManager::new(state.clone());
    manager.stop(); // only sets a flag; no thread is running here
    assert!(!manager.is_paused());
    assert_eq!(state.read().status, ConnectionStatus::Disconnected);
    assert!(manager.engine_handle().is_none());
    assert!(manager.engine_names().is_empty());
}

#[test]
fn stop_while_paused_resets_status_to_disconnected() {
    let tmp = tempfile::tempdir().unwrap();
    let state = new_shared_state();
    let manager = started_manager(state.clone(), &tmp);
    assert_eq!(manager.engine_names(), vec!["Docs".to_string()]);

    manager.pause();
    assert!(manager.is_paused());
    manager.stop();

    // The worker loop observes the stop flag and publishes Disconnected when
    // it exits; bounded wait instead of a fixed sleep.
    wait_until("manager worker to publish Disconnected after stop", Duration::from_secs(4), || {
        state.read().status == ConnectionStatus::Disconnected
    });
    assert!(manager.is_paused(), "stop does not mutate the pause toggle");
    assert_eq!(manager.engine_names(), vec!["Docs".to_string()]);
}

#[test]
fn stop_can_be_called_multiple_times_and_is_idempotent() {
    let tmp = tempfile::tempdir().unwrap();
    let state = new_shared_state();
    let manager = started_manager(state.clone(), &tmp);
    manager.stop();
    wait_until("manager worker to publish Disconnected after stop", Duration::from_secs(4), || {
        state.read().status == ConnectionStatus::Disconnected
    });
    let entries_after_first_stop = state.read().log.entries().len();

    manager.stop();
    assert_eq!(state.read().status, ConnectionStatus::Disconnected);
    assert_eq!(
        state.read().log.entries().len(),
        entries_after_first_stop,
        "repeated stop must not write extra log entries"
    );
    assert!(!manager.is_paused());
}

// ─── Shared-state independence ────────────────────────────────────────────────

#[test]
fn two_managers_share_state_correctly() {
    // Two managers wrapping the same Arc<RwLock<_>> should see each other's writes.
    let state = new_shared_state();
    let manager1 = SyncManager::new(state.clone());
    let manager2 = SyncManager::new(state.clone());

    manager1.pause();
    // manager2 observes the status written by manager1
    assert_eq!(state.read().status, ConnectionStatus::Paused);
    assert!(manager1.is_paused());

    manager2.resume();
    assert!(!manager2.is_paused());
}

#[test]
fn manager_pause_does_not_affect_separate_state() {
    let state1 = new_shared_state();
    let state2 = new_shared_state();
    let manager1 = SyncManager::new(state1.clone());
    let _manager2 = SyncManager::new(state2.clone());

    manager1.pause();

    assert_eq!(state1.read().status, ConnectionStatus::Paused);
    // state2 is unrelated and must remain Disconnected
    assert_eq!(state2.read().status, ConnectionStatus::Disconnected);
}

// ─── Per-share isolated states ───────────────────────────────────────────────

#[test]
fn two_shares_get_distinct_isolated_states() {
    let tmp = tempfile::tempdir().unwrap();
    let state = new_shared_state();
    let manager = SyncManager::new(state.clone());
    let cfg = two_share_cfg(&tmp);
    let config_root = tmp.path().join("config");
    fs::create_dir_all(&config_root).unwrap();
    manager.start_with_config_root(cfg, config_root);

    let docs = manager.state_for("Docs").expect("Docs state");
    let backup = manager.state_for("Backup").expect("Backup state");
    assert!(
        Arc::ptr_eq(&docs, &state),
        "primary share should reuse manager.state"
    );
    assert!(
        !Arc::ptr_eq(&docs, &backup),
        "each share must have its own isolated state"
    );
    assert!(manager.state_for("Missing").is_none());

    let states = manager.share_states();
    assert_eq!(states.len(), 2);
    assert!(Arc::ptr_eq(states.get("Docs").unwrap(), &docs));
    assert!(Arc::ptr_eq(states.get("Backup").unwrap(), &backup));

    // Every share state (and the primary) gets the share status list.
    wait_until("per-share status list", Duration::from_secs(4), || {
        state.read().shares.len() == 2
            && docs.read().shares.len() == 2
            && backup.read().shares.len() == 2
    });

    wait_until("both shares log connecting", Duration::from_secs(4), || {
        docs.read()
            .log
            .entries()
            .iter()
            .any(|e| e.contains("[Docs] Connecting to"))
            && backup
                .read()
                .log
                .entries()
                .iter()
                .any(|e| e.contains("[Backup] Connecting to"))
    });
    let docs_log = docs.read().log.entries().join("\n");
    let backup_log = backup.read().log.entries().join("\n");
    assert!(
        !docs_log.contains("[Backup]"),
        "Docs state log leaked Backup entries: {docs_log}"
    );
    assert!(
        !backup_log.contains("[Docs]"),
        "Backup state log leaked Docs entries: {backup_log}"
    );

    manager.stop_and_join();
    assert_eq!(docs.read().status, ConnectionStatus::Disconnected);
    assert_eq!(backup.read().status, ConnectionStatus::Disconnected);
    assert_eq!(state.read().status, ConnectionStatus::Disconnected);
}

#[test]
fn pause_and_resume_update_all_share_states() {
    let tmp = tempfile::tempdir().unwrap();
    let state = new_shared_state();
    let manager = SyncManager::new(state.clone());
    // Start paused so worker threads never overwrite the Paused status.
    manager.pause();
    let cfg = two_share_cfg(&tmp);
    let config_root = tmp.path().join("config");
    fs::create_dir_all(&config_root).unwrap();
    manager.start_with_config_root(cfg, config_root);
    let docs = manager.state_for("Docs").unwrap();
    let backup = manager.state_for("Backup").unwrap();

    manager.pause();
    for st in [&state, &docs, &backup] {
        assert_eq!(st.read().status, ConnectionStatus::Paused);
        assert!(
            st.read()
                .log
                .entries()
                .iter()
                .any(|e| e.contains("Sync paused by user.")),
            "pause log missing"
        );
    }

    manager.resume();
    for st in [&state, &docs, &backup] {
        assert!(
            st.read()
                .log
                .entries()
                .iter()
                .any(|e| e.contains("Sync resumed.")),
            "resume log missing"
        );
    }
    manager.stop_and_join();
}

#[test]
fn adopt_and_retry_log_into_target_share_state() {
    let tmp = tempfile::tempdir().unwrap();
    let state = new_shared_state();
    let manager = SyncManager::new(state.clone());
    let cfg = two_share_cfg(&tmp);
    let config_root = tmp.path().join("config");
    fs::create_dir_all(&config_root).unwrap();
    manager.start_with_config_root(cfg, config_root);
    let docs = manager.state_for("Docs").unwrap();
    let backup = manager.state_for("Backup").unwrap();

    assert!(manager.adopt_share("Docs"));
    assert!(manager.retry_share("Backup"));

    let docs_log = docs.read().log.entries().join("\n");
    let backup_log = backup.read().log.entries().join("\n");
    assert!(docs_log.contains("Adopt requested for share 'Docs'"), "{docs_log}");
    assert!(!docs_log.contains("Retry requested for share 'Backup'"), "{docs_log}");
    assert!(
        backup_log.contains("Retry requested for share 'Backup'"),
        "{backup_log}"
    );
    assert!(
        !backup_log.contains("Adopt requested for share 'Docs'"),
        "{backup_log}"
    );
    manager.stop_and_join();
}

#[test]
fn update_exclusions_with_zero_engines_is_noop() {
    let state = new_shared_state();
    let manager = SyncManager::new(state);
    manager.update_exclusions(&["*.log".into()], &["^cache/".into()]);
    assert!(manager.engine_names().is_empty());
}

#[test]
fn update_exclusions_reconnects_running_share_sessions() {
    let tmp = tempfile::tempdir().unwrap();
    let state = new_shared_state();
    let manager = SyncManager::new(state.clone());
    let cfg = two_share_cfg(&tmp);
    let config_root = tmp.path().join("config");
    fs::create_dir_all(&config_root).unwrap();
    manager.start_with_config_root(cfg, config_root);

    let docs_state = manager.state_for("Docs").unwrap();
    let backup_state = manager.state_for("Backup").unwrap();
    let count_connecting = |st: &bytehive_filesync::gui::state::SharedState, name: &str| {
        st.read()
            .log
            .entries()
            .iter()
            .filter(|e| e.contains(&format!("[{name}] Connecting to")))
            .count()
    };
    wait_until("initial share connections", Duration::from_secs(4), || {
        count_connecting(&docs_state, "Docs") >= 1
            && count_connecting(&backup_state, "Backup") >= 1
    });
    let docs_before = count_connecting(&docs_state, "Docs");
    let backup_before = count_connecting(&backup_state, "Backup");

    manager.update_exclusions(&["**/*.log".into()], &["^cache/".into()]);

    let docs_engine = manager.engine_for("Docs").unwrap();
    let backup_engine = manager.engine_for("Backup").unwrap();
    assert!(docs_engine.is_excluded(Path::new("secret.log")));
    assert!(docs_engine.is_excluded(Path::new("cache/x")));
    assert!(backup_engine.is_excluded(Path::new("secret.log")));
    assert!(backup_engine.is_excluded(Path::new("cache/x")));

    wait_until("Docs reconnects after exclusion update", Duration::from_secs(4), || {
        count_connecting(&docs_state, "Docs") > docs_before
    });
    wait_until(
        "Backup reconnects after exclusion update",
        Duration::from_secs(4),
        || count_connecting(&backup_state, "Backup") > backup_before,
    );
    let docs_log = docs_state.read().log.entries().join("\n");
    let backup_log = backup_state.read().log.entries().join("\n");
    assert!(
        !docs_log.contains("Retry requested"),
        "exclusions update must not log a user Retry: {docs_log}"
    );
    assert!(
        !backup_log.contains("Retry requested"),
        "exclusions update must not log a user Retry: {backup_log}"
    );
    manager.stop_and_join();
}

#[test]
fn update_exclusions_applies_live_to_all_share_engines() {
    let tmp = tempfile::tempdir().unwrap();
    let state = new_shared_state();
    let manager = SyncManager::new(state.clone());
    let cfg = two_share_cfg(&tmp);
    let config_root = tmp.path().join("config");
    fs::create_dir_all(&config_root).unwrap();
    manager.start_with_config_root(cfg, config_root);

    let docs = manager.engine_for("Docs").expect("Docs engine");
    let backup = manager.engine_for("Backup").expect("Backup engine");
    assert!(!docs.is_excluded(Path::new("secret.log")));
    assert!(!backup.is_excluded(Path::new("secret.log")));

    manager.update_exclusions(&["**/*.log".into()], &["^cache/".into()]);
    for engine in [&docs, &backup] {
        assert!(engine.is_excluded(Path::new("secret.log")));
        assert!(engine.is_excluded(Path::new("sub/other.log")));
        assert!(engine.is_excluded(Path::new("cache/entry")));
        assert!(!engine.is_excluded(Path::new("ok.txt")));
    }

    manager.update_exclusions(&[], &[]);
    for engine in [&docs, &backup] {
        assert!(!engine.is_excluded(Path::new("secret.log")));
        assert!(!engine.is_excluded(Path::new("cache/entry")));
    }
    manager.stop_and_join();
}

#[test]
fn per_share_trash_operations_target_named_share() {
    let tmp = tempfile::tempdir().unwrap();
    let state = new_shared_state();
    let manager = SyncManager::new(state.clone());
    let cfg = two_share_cfg(&tmp);
    let docs_local = cfg.shares[0].local.clone();
    fs::write(docs_local.join("a.txt"), b"a").unwrap();
    let config_root = tmp.path().join("config");
    fs::create_dir_all(&config_root).unwrap();
    manager.start_with_config_root(cfg, config_root);

    let docs_engine = manager.engine_for("Docs").unwrap();
    docs_engine
        .trash_manager()
        .move_to_trash_rel(Path::new("a.txt"), "test")
        .unwrap();
    manager.refresh_trash_for("Docs");
    let docs = manager.state_for("Docs").unwrap();
    let backup = manager.state_for("Backup").unwrap();
    assert_eq!(docs.read().trash.len(), 1);
    assert!(backup.read().trash.is_empty());
    let id = docs.read().trash[0].id.clone();

    let restored = manager.restore_trash_entry_for("Docs", &id, None).unwrap();
    assert_eq!(restored.to_string_lossy(), "a.txt");
    assert!(docs.read().trash.is_empty());
    assert!(docs
        .read()
        .log
        .entries()
        .iter()
        .any(|l| l.contains("Trash entry restored")));
    assert!(backup
        .read()
        .log
        .entries()
        .iter()
        .all(|l| !l.contains("Trash entry restored")));

    assert_eq!(manager.empty_trash_for("Backup"), 0);
    assert_eq!(manager.purge_expired_trash_for("Backup"), 0);
    assert!(manager.restore_trash_entry_for("Nope", "id", None).is_err());
    assert!(manager.purge_trash_entry_for("Nope", "id").is_err());
    manager.stop_and_join();
}

#[test]
fn seeded_restart_preserves_per_share_states_and_counters() {
    let tmp = tempfile::tempdir().unwrap();
    let state = new_shared_state();
    let manager1 = SyncManager::new(state.clone());
    let cfg = two_share_cfg(&tmp);
    let config_root = tmp.path().join("config");
    fs::create_dir_all(&config_root).unwrap();
    manager1.start_with_config_root(cfg.clone(), config_root.clone());

    let old_docs = manager1.state_for("Docs").unwrap();
    let old_backup = manager1.state_for("Backup").unwrap();
    wait_until("first manager shares running", Duration::from_secs(4), || {
        old_docs
            .read()
            .log
            .entries()
            .iter()
            .any(|e| e.contains("[Docs] Connecting to"))
            && old_backup
                .read()
                .log
                .entries()
                .iter()
                .any(|e| e.contains("[Backup] Connecting to"))
    });
    {
        let mut s = old_docs.write();
        s.files_sent = 42;
        s.bytes_sent = 4200;
        s.files_received = 3;
        s.bytes_received = 300;
        s.log_event("seed-docs");
    }
    {
        let mut s = old_backup.write();
        s.files_sent = 7;
        s.bytes_sent = 700;
        s.files_received = 1;
        s.bytes_received = 100;
        s.log_event("seed-backup");
    }
    let existing = manager1.share_states();
    manager1.stop_and_join();

    let new_primary = new_shared_state();
    let manager2 = SyncManager::new(new_primary.clone());
    manager2.start_with_config_root_and_states(cfg, config_root, existing);

    let docs2 = manager2.state_for("Docs").unwrap();
    let backup2 = manager2.state_for("Backup").unwrap();
    assert!(Arc::ptr_eq(&docs2, &old_docs));
    assert!(Arc::ptr_eq(&backup2, &old_backup));
    assert!(
        !Arc::ptr_eq(&docs2, &new_primary),
        "seeded state should win over the fresh manager.state"
    );
    assert_eq!(docs2.read().files_sent, 42);
    assert_eq!(docs2.read().bytes_sent, 4200);
    assert_eq!(docs2.read().files_received, 3);
    assert_eq!(docs2.read().bytes_received, 300);
    assert_eq!(backup2.read().files_sent, 7);
    assert_eq!(backup2.read().bytes_sent, 700);
    assert_eq!(backup2.read().files_received, 1);
    assert_eq!(backup2.read().bytes_received, 100);
    assert!(docs2.read().log.entries().iter().any(|e| e == "seed-docs"));
    assert!(backup2
        .read()
        .log
        .entries()
        .iter()
        .any(|e| e == "seed-backup"));

    // Even when seeded states are used, the new manager's primary state gets
    // the share status list.
    wait_until("seeded manager status list", Duration::from_secs(4), || {
        new_primary.read().shares.len() == 2
    });
    manager2.stop_and_join();
}
