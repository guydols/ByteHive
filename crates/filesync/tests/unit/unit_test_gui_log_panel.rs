use crate::gui::state::EventLog;

#[test]
fn view_empty_log_collapsed_does_not_panic() {
    let log = EventLog::new();
    let _ = super::view(&log, false);
}

#[test]
fn view_empty_log_expanded_does_not_panic() {
    let log = EventLog::new();
    let _ = super::view(&log, true);
}

#[test]
fn view_with_single_entry_collapsed_does_not_panic() {
    let mut log = EventLog::new();
    log.push("Connected to server");
    let _ = super::view(&log, false);
}

#[test]
fn view_with_single_entry_expanded_does_not_panic() {
    let mut log = EventLog::new();
    log.push("Connected to server");
    let _ = super::view(&log, true);
}

#[test]
fn view_with_multiple_entries_collapsed_does_not_panic() {
    let mut log = EventLog::new();
    log.push("Connecting to 192.168.1.10:9000 …");
    log.push("Initial sync started");
    log.push("Sync complete — 42 files transferred");
    let _ = super::view(&log, false);
}

#[test]
fn view_with_multiple_entries_expanded_does_not_panic() {
    let mut log = EventLog::new();
    log.push("Connecting to 192.168.1.10:9000 …");
    log.push("Initial sync started");
    log.push("Sync complete — 42 files transferred");
    let _ = super::view(&log, true);
}

#[test]
fn view_at_full_capacity_collapsed_does_not_panic() {
    let mut log = EventLog::new();
    for i in 0..60 {
        log.push(format!("event-{i}"));
    }
    let _ = super::view(&log, false);
}

#[test]
fn view_at_full_capacity_expanded_does_not_panic() {
    let mut log = EventLog::new();
    for i in 0..60 {
        log.push(format!("event-{i}"));
    }
    let _ = super::view(&log, true);
}

#[test]
fn view_with_long_log_line_does_not_panic() {
    let mut log = EventLog::new();
    log.push("A".repeat(500));
    let _ = super::view(&log, false);
    let _ = super::view(&log, true);
}
