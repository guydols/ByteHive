use super::*;
use serde_json::json;
use std::io::Read;
use std::sync::Arc;

const MB: u64 = 1024 * 1024;

fn tmp() -> tempfile::TempDir {
    tempfile::tempdir().expect("tempdir")
}

fn read(path: &Path) -> String {
    let mut s = String::new();
    File::open(path).unwrap().read_to_string(&mut s).unwrap();
    s
}

fn write_file(path: &Path, bytes: usize) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, vec![b'x'; bytes]).unwrap();
}

fn set_age(path: &Path, when: SystemTime) {
    let f = OpenOptions::new().write(true).open(path).unwrap();
    f.set_modified(when).unwrap();
}

// ---- default path resolution -------------------------------------------

#[test]
fn default_dir_is_next_to_binary() {
    let d = default_log_dir_from(Ok(PathBuf::from("/opt/bh/bin/bytehive")));
    assert_eq!(d, PathBuf::from("/opt/bh/bin/logs"));
}

#[test]
fn default_dir_falls_back_to_cwd_when_exe_unknown() {
    let d = default_log_dir_from(Err(io::Error::other("no exe")));
    assert_eq!(d, PathBuf::from("logs"));
}

#[test]
fn default_dir_falls_back_when_exe_has_no_parent() {
    let d = default_log_dir_from(Ok(PathBuf::from("bytehive")));
    assert_eq!(d, PathBuf::from("logs"));
}

#[test]
fn resolve_uses_configured_dir_verbatim() {
    let cfg = LoggingConfig {
        dir: Some("/var/log/bytehive".into()),
        ..Default::default()
    };
    assert_eq!(resolve_log_dir(&cfg), PathBuf::from("/var/log/bytehive"));
}

#[test]
fn resolve_treats_blank_dir_as_unset() {
    let cfg = LoggingConfig {
        dir: Some("   ".into()),
        ..Default::default()
    };
    assert_eq!(
        resolve_log_dir(&cfg),
        default_log_dir_from(std::env::current_exe())
    );
}

#[test]
fn layout_paths() {
    let root = Path::new("/r");
    assert_eq!(server_log_path(root), PathBuf::from("/r/server/server.log"));
    assert_eq!(bus_log_path(root), PathBuf::from("/r/bus/bus.jsonl"));
}

// ---- rotation ------------------------------------------------------------

#[test]
fn rotates_exactly_at_size_boundary() {
    let dir = tmp();
    let path = dir.path().join("a.log");
    let rf = RotatingFile {
        path: path.clone(),
        max_bytes: Some(100),
        max_files: 3,
        state: Mutex::new(None),
    };
    rf.write_line(&[b'a'; 60]).unwrap();
    rf.write_line(&[b'b'; 40]).unwrap(); // exactly 100: no rotation
    assert!(!numbered(&path, 1).exists());
    assert_eq!(fs::metadata(&path).unwrap().len(), 100);

    rf.write_line(b"c").unwrap(); // 101 > 100: rotate
    assert_eq!(fs::metadata(numbered(&path, 1)).unwrap().len(), 100);
    assert_eq!(read(&path), "c");
}

#[test]
fn oversized_single_record_is_written_not_looped() {
    let dir = tmp();
    let path = dir.path().join("big.log");
    let rf = RotatingFile {
        path: path.clone(),
        max_bytes: Some(10),
        max_files: 2,
        state: Mutex::new(None),
    };
    rf.write_line(&[b'z'; 50]).unwrap();
    assert_eq!(fs::metadata(&path).unwrap().len(), 50);
    assert!(!numbered(&path, 1).exists());
}

#[test]
fn max_file_mb_zero_disables_rotation() {
    let dir = tmp();
    let path = dir.path().join("nolimit.log");
    let rf = RotatingFile::new(&path, 0, 3);
    for _ in 0..5 {
        rf.write_line(&[b'q'; 1000]).unwrap();
    }
    assert_eq!(fs::metadata(&path).unwrap().len(), 5000);
    assert!(!numbered(&path, 1).exists());
}

#[test]
fn max_files_prunes_oldest() {
    let dir = tmp();
    let path = dir.path().join("p.log");
    let rf = RotatingFile {
        path: path.clone(),
        max_bytes: Some(10),
        max_files: 2,
        state: Mutex::new(None),
    };
    // Each write of 10 bytes after the first forces a rotation.
    for tag in [b'1', b'2', b'3', b'4'] {
        rf.write_line(&[tag; 10]).unwrap();
    }
    // active = 4, .1 = 3, .2 = 2, and "1" has been pruned
    assert_eq!(read(&path), "4".repeat(10));
    assert_eq!(read(&numbered(&path, 1)), "3".repeat(10));
    assert_eq!(read(&numbered(&path, 2)), "2".repeat(10));
    assert!(!numbered(&path, 3).exists());
}

#[test]
fn max_files_zero_keeps_no_rotated_copies() {
    let dir = tmp();
    let path = dir.path().join("z.log");
    let rf = RotatingFile {
        path: path.clone(),
        max_bytes: Some(10),
        max_files: 0,
        state: Mutex::new(None),
    };
    rf.write_line(&[b'a'; 10]).unwrap();
    rf.write_line(&[b'b'; 10]).unwrap();
    assert_eq!(read(&path), "b".repeat(10));
    assert!(!numbered(&path, 1).exists());
}

#[test]
fn rotation_survives_concurrent_writers() {
    let dir = tmp();
    let path = dir.path().join("c.log");
    let rf = Arc::new(RotatingFile {
        path: path.clone(),
        max_bytes: Some(4096),
        max_files: 50,
        state: Mutex::new(None),
    });
    let mut handles = Vec::new();
    for t in 0..4 {
        let rf = Arc::clone(&rf);
        handles.push(std::thread::spawn(move || {
            for i in 0..200 {
                let line = format!("{t:02}-{i:04}-{}\n", "p".repeat(50));
                rf.write_line(line.as_bytes()).unwrap();
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
    // Every surviving line is intact (no interleaving within a line).
    let mut total = 0;
    for n in std::iter::once(path.clone()).chain((1..=50).map(|i| numbered(&path, i))) {
        if let Ok(s) = fs::read_to_string(&n) {
            for line in s.lines() {
                assert!(line.ends_with(&"p".repeat(50)), "torn line: {line}");
                total += 1;
            }
        }
    }
    assert_eq!(total, 800);
}

#[test]
fn io_error_is_returned_not_panicked() {
    let dir = tmp();
    // A path whose parent is a regular file cannot be created.
    let blocker = dir.path().join("blocker");
    fs::write(&blocker, b"x").unwrap();
    let rf = RotatingFile::new(blocker.join("sub").join("f.log"), 1, 1);
    assert!(rf.write_line(b"hello\n").is_err());
    let sink = LogSink::new("test", rf);
    sink.write_line(b"again\n");
    sink.write_line(b"again\n");
    assert_eq!(sink.lost_records(), 2);
}

// ---- cleanup -----------------------------------------------------------

#[test]
fn parse_rotated_names() {
    assert_eq!(parse_rotated_name("server.log.1"), Some(1));
    assert_eq!(parse_rotated_name("bus.jsonl.12"), Some(12));
    assert_eq!(parse_rotated_name("server.log"), None);
    assert_eq!(parse_rotated_name("bus.jsonl"), None);
    assert_eq!(parse_rotated_name("notes.txt.1"), None);
    assert_eq!(parse_rotated_name("server.log.bak"), None);
    assert_eq!(parse_rotated_name("server.log."), None);
}

#[test]
fn retention_deletes_only_expired_rotated_files() {
    let dir = tmp();
    let root = dir.path();
    let now = SystemTime::now();
    let old = now - Duration::from_secs(30 * 86_400);
    let recent = now - Duration::from_secs(86_400);

    let old_rot = root.join("server/server.log.1");
    let recent_rot = root.join("server/server.log.2");
    let old_active = root.join("server/server.log");
    write_file(&old_rot, 10);
    write_file(&recent_rot, 10);
    write_file(&old_active, 10);
    set_age(&old_rot, old);
    set_age(&recent_rot, recent);
    set_age(&old_active, old);

    let policy = RetentionPolicy {
        retention: Some(Duration::from_secs(14 * 86_400)),
        max_total_bytes: None,
    };
    let report = cleanup(root, &policy, now);
    assert_eq!(report.deleted_expired, 1);
    assert_eq!(report.bytes_freed, 10);
    assert!(!old_rot.exists());
    assert!(recent_rot.exists());
    assert!(old_active.exists(), "active file must never be deleted");
}

#[test]
fn retention_zero_keeps_everything() {
    let dir = tmp();
    let now = SystemTime::now();
    let f = dir.path().join("bus/bus.jsonl.1");
    write_file(&f, 5);
    set_age(&f, now - Duration::from_secs(365 * 86_400));
    let policy = RetentionPolicy::from_config(&LoggingConfig {
        retention_days: 0,
        max_total_mb: 0,
        ..Default::default()
    });
    assert_eq!(policy.retention, None);
    cleanup(dir.path(), &policy, now);
    assert!(f.exists());
}

#[test]
fn cleanup_without_limits_deletes_nothing() {
    let dir = tmp();
    let path = dir.path().join("server/server.log");
    let rf = RotatingFile {
        path: path.clone(),
        max_bytes: Some(4),
        max_files: 2,
        state: Mutex::new(None),
    };
    for _ in 0..4 {
        rf.write_line(b"abcd").unwrap();
    }
    let policy = RetentionPolicy {
        retention: None,
        max_total_bytes: None,
    };
    let report = cleanup(dir.path(), &policy, SystemTime::now());
    assert_eq!(report.deleted_expired + report.deleted_for_size, 0);
    assert!(path.exists());
    assert!(numbered(&path, 2).exists());
    assert!(!numbered(&path, 3).exists());
}

#[test]
fn total_cap_deletes_oldest_rotated_first_and_never_active() {
    let dir = tmp();
    let root = dir.path();
    let now = SystemTime::now();
    // Four rotated files of 1000 bytes: ages 4h (oldest) .. 1h (newest).
    let a = root.join("server/server.log.3"); // oldest
    let b = root.join("server/server.log.2");
    let c = root.join("bus/bus.jsonl.2");
    let d = root.join("bus/bus.jsonl.1"); // newest rotated
    let active_srv = root.join("server/server.log");
    let active_bus = root.join("bus/bus.jsonl");
    write_file(&a, 1000);
    write_file(&b, 1000);
    write_file(&c, 1000);
    write_file(&d, 1000);
    write_file(&active_srv, 1000);
    write_file(&active_bus, 1000);
    set_age(&a, now - Duration::from_secs(4 * 3600));
    set_age(&b, now - Duration::from_secs(3 * 3600));
    set_age(&c, now - Duration::from_secs(2 * 3600));
    set_age(&d, now - Duration::from_secs(3600));
    set_age(&active_srv, now - Duration::from_secs(10 * 86_400));
    set_age(&active_bus, now - Duration::from_secs(10 * 86_400));

    // Total = 6000 bytes, cap = 4500: deleting a (1000) leaves 5000,
    // deleting b (1000) leaves 4000 <= cap, so exactly a and b go.
    let policy = RetentionPolicy {
        retention: None,
        max_total_bytes: Some(4500),
    };
    let report = cleanup(root, &policy, now);
    assert_eq!(report.deleted_for_size, 2);
    assert!(!a.exists(), "oldest rotated file goes first");
    assert!(!b.exists(), "second oldest goes next");
    assert!(c.exists());
    assert!(d.exists());
    assert!(active_srv.exists(), "active file never deleted");
    assert!(active_bus.exists(), "active file never deleted");
    assert_eq!(report.total_bytes_after, 4000);
    assert!(!report.over_cap_with_active);
}

#[test]
fn total_cap_reports_when_only_active_files_exceed_cap() {
    let dir = tmp();
    let root = dir.path();
    let active = root.join("server/server.log");
    write_file(&active, 5000);
    let policy = RetentionPolicy {
        retention: None,
        max_total_bytes: Some(1000),
    };
    let report = cleanup(root, &policy, SystemTime::now());
    assert!(active.exists());
    assert!(report.over_cap_with_active);
    assert_eq!(report.deleted_for_size, 0);
    assert_eq!(report.total_bytes_after, 5000);
}

#[test]
fn cleanup_on_missing_root_is_noop() {
    let dir = tmp();
    let report = cleanup(
        &dir.path().join("does-not-exist"),
        &RetentionPolicy {
            retention: Some(Duration::from_secs(1)),
            max_total_bytes: Some(1),
        },
        SystemTime::now(),
    );
    assert_eq!(report, CleanupReport::default());
}

#[test]
fn policy_from_config_maps_units() {
    let p = RetentionPolicy::from_config(&LoggingConfig::default());
    assert_eq!(p.retention, Some(Duration::from_secs(14 * 86_400)));
    assert_eq!(p.max_total_bytes, Some(500 * MB));
}

// ---- formatting & redaction ---------------------------------------------

#[test]
fn utc_formatting_known_values() {
    assert_eq!(format_utc_ms(0), "1970-01-01T00:00:00.000Z");
    assert_eq!(format_utc_ms(1_700_000_000_123), "2023-11-14T22:13:20.123Z");
    // leap day
    assert_eq!(format_utc_ms(951_782_400_000), "2000-02-29T00:00:00.000Z");
}

#[test]
fn redacts_credentials_and_keeps_other_fields() {
    let mut v = json!({
        "user": "alice",
        "password": "hunter2",
        "meta": {
            "api_key": "k-123",
            "session_token": "s-456",
            "admin_token": "a-789",
            "login": {"u": "alice", "p": "x"},
            "node_id": "gui-1"
        },
        "items": [{"token": "z"}, {"name": "ok"}],
        "authz": "Bearer abc.def",
        "note": "plain text"
    });
    redact_payload(&mut v);
    assert_eq!(v["user"], "alice");
    assert_eq!(v["password"], REDACTED);
    assert_eq!(v["meta"]["api_key"], REDACTED);
    assert_eq!(v["meta"]["session_token"], REDACTED);
    assert_eq!(v["meta"]["admin_token"], REDACTED);
    assert_eq!(v["meta"]["login"], REDACTED);
    assert_eq!(v["meta"]["node_id"], "gui-1");
    assert_eq!(v["items"][0]["token"], REDACTED);
    assert_eq!(v["items"][1]["name"], "ok");
    assert_eq!(v["authz"], REDACTED);
    assert_eq!(v["note"], "plain text");
}

#[test]
fn redaction_key_matching() {
    for k in [
        "password",
        "Password",
        "API-KEY",
        "apikey",
        "session_token",
        "secret",
        "Authorization",
        "key",
        "session",
    ] {
        assert!(is_sensitive_key(k), "{k} should be sensitive");
    }
    for k in [
        "username",
        "user",
        "display_name",
        "node_id",
        "keys_count_label",
        "topic",
    ] {
        assert!(!is_sensitive_key(k), "{k} should not be sensitive");
    }
}

#[test]
fn redaction_leaves_scalars_untouched() {
    let mut v = json!(42);
    redact_payload(&mut v);
    assert_eq!(v, json!(42));
    let mut n = Value::Null;
    redact_payload(&mut n);
    assert_eq!(n, Value::Null);
}

#[test]
fn bus_line_has_expected_shape_and_is_redacted() {
    let msg = BusMessage {
        id: 7,
        source: "core".into(),
        topic: "auth.login".into(),
        payload: json!({"user": "alice", "password": "hunter2"}),
        timestamp_ms: 1_700_000_000_123,
    };
    let line = bus_record_line(&msg);
    assert!(line.ends_with('\n'));
    assert_eq!(line.matches('\n').count(), 1, "exactly one line");
    assert!(!line.contains("hunter2"));
    let parsed: Value = serde_json::from_str(line.trim_end()).unwrap();
    let obj = parsed.as_object().unwrap();
    let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["id", "payload", "source", "timestamp", "topic"]);
    assert_eq!(parsed["id"], 7);
    assert_eq!(parsed["source"], "core");
    assert_eq!(parsed["topic"], "auth.login");
    assert_eq!(parsed["timestamp"], "2023-11-14T22:13:20.123Z");
    assert_eq!(parsed["payload"]["user"], "alice");
    assert_eq!(parsed["payload"]["password"], REDACTED);
}

#[test]
fn bus_line_payload_with_newlines_stays_one_line() {
    let msg = BusMessage {
        id: 1,
        source: "s".into(),
        topic: "t".into(),
        payload: json!({"text": "a\nb"}),
        timestamp_ms: 0,
    };
    let line = bus_record_line(&msg);
    assert_eq!(line.matches('\n').count(), 1);
}

#[test]
fn server_line_format() {
    let record = log::Record::builder()
        .args(format_args!("hello {}", 1))
        .level(log::Level::Warn)
        .target("bytehive::x")
        .build();
    let line = format_server_line(0, &record);
    assert_eq!(
        line,
        "1970-01-01T00:00:00.000Z WARN  [bytehive::x] hello 1\n"
    );
}

// ---- bus logger end-to-end -------------------------------------------------

#[test]
fn bus_logger_captures_burst_losslessly_and_writes_jsonl() {
    let dir = tmp();
    let bus = MessageBus::new();
    let cfg = LoggingConfig {
        max_file_mb: 0,
        ..Default::default()
    };
    let handle = spawn_bus_logger(&bus, dir.path(), &cfg).unwrap();
    let n = 5_000u64;
    for i in 0..n {
        bus.publish(
            "src",
            "filesync.file_changed",
            json!({"i": i, "password": "p"}),
        );
    }
    drop(bus); // disconnects the logger's subscription -> thread exits
    handle.join().unwrap();

    let text = read(&bus_log_path(dir.path()));
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len() as u64, n);
    for (idx, l) in lines.iter().enumerate() {
        let v: Value = serde_json::from_str(l).expect("valid json line");
        assert_eq!(v["id"].as_u64().unwrap(), idx as u64 + 1);
        assert_eq!(v["payload"]["password"], REDACTED);
    }
}
