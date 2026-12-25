use bytehive_core::app::{App, AppContext, AppManifest};
use bytehive_core::config::LoggingConfig;
use bytehive_core::config_store::{config_file_lock, lock_config_file, ConfigStore};
use bytehive_core::error::CoreError;
use bytehive_core::logging::{
    bus_log_path, cleanup, default_log_dir_from, is_sensitive_key, parse_rotated_name,
    redact_payload, resolve_log_dir, rotate_files, server_log_path, LogSink, RetentionPolicy,
    RotatingFile, REDACTED,
};
use bytehive_core::settings::{
    validate_settings_username, SettingsError, SettingsStore, UserSettings, UserSettingsPatch,
};
use bytehive_core::{AppRegistry, FrameworkConfig, MessageBus, ShareStore, UserStore};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

fn running_as_root() -> bool {
    use std::os::unix::fs::MetadataExt;
    // A freshly created temp file is owned by the process's effective uid;
    // root bypasses mode-based permission checks.
    let probe_dir = tempfile::tempdir().unwrap();
    let probe = probe_dir.path().join("uid-probe");
    std::fs::write(&probe, b"").unwrap();
    std::fs::metadata(&probe).unwrap().uid() == 0
}

// ───────────────────────────────────────────────────────────────────────────
// Settings
// ───────────────────────────────────────────────────────────────────────────

#[test]
fn settings_validation_and_errors() {
    // Display for all variants.
    assert_eq!(SettingsError::Invalid("x".into()).to_string(), "x");
    assert_eq!(SettingsError::InvalidUser("u".into()).to_string(), "u");
    assert_eq!(SettingsError::Io("io".into()).to_string(), "io");

    // Username validation.
    assert_eq!(validate_settings_username("  alice  ").unwrap(), "alice");
    for bad in [
        "",
        "   ",
        "..",
        "a..b",
        "a/b",
        "a\\b",
        "bad\0name",
        "bad\nname",
        &"x".repeat(129),
    ] {
        assert!(
            matches!(validate_settings_username(bad), Err(SettingsError::InvalidUser(_))),
            "bad username {bad:?}"
        );
    }

    // UserSettings validation including single-component edge cases.
    let base = UserSettings::default();
    base.validate().unwrap();
    let bad_patches = [
        json!({"notes_default_share": "bad\u{0007}name"}),
        json!({"notes_default_folder": "bad\u{0001}"}),
        json!({"notes_default_share": "."}),
        json!({"notes_default_share": ".bh_filesync"}),
        json!({"notes_default_folder": "a..b"}),
        json!({"notes_default_folder": ".hidden"}),
    ];
    for p in bad_patches {
        let patch: UserSettingsPatch = serde_json::from_value(p.clone()).unwrap();
        assert!(
            matches!(base.apply_patch(&patch), Err(SettingsError::Invalid(_))),
            "patch should be invalid: {p}"
        );
    }
}

#[test]
fn settings_store_paths_and_io_errors() {
    let tmp = tempfile::tempdir().unwrap();

    // from_config_path handles an existing directory vs a file path vs bare name.
    assert_eq!(
        SettingsStore::from_config_path(tmp.path()).config_dir(),
        tmp.path()
    );
    assert_eq!(
        SettingsStore::from_config_path(&tmp.path().join("config.toml")).config_dir(),
        tmp.path()
    );
    assert_eq!(
        SettingsStore::from_config_path(Path::new("config.toml")).config_dir(),
        Path::new(".")
    );

    // Blocking the `users` path with a file yields Io errors for get/patch.
    let blocker = tmp.path().join("users");
    std::fs::write(&blocker, b"x").unwrap();
    let store = SettingsStore::new(tmp.path());
    assert!(matches!(store.get("alice"), Err(SettingsError::Io(_))));
    assert!(matches!(
        store.patch("alice", &UserSettingsPatch::default()),
        Err(SettingsError::Io(_))
    ));
    std::fs::remove_file(&blocker).unwrap();

    // A directory where the settings file should be -> read error.
    let users_dir = tmp.path().join("users");
    std::fs::create_dir_all(users_dir.join("diruser.toml")).unwrap();
    assert!(matches!(store.get("diruser"), Err(SettingsError::Io(_))));

    // Corrupt settings file -> parse Io error on get and patch.
    std::fs::write(users_dir.join("bad.toml"), b"theme = [").unwrap();
    assert!(matches!(store.get("bad"), Err(SettingsError::Io(_))));
    assert!(matches!(
        store.patch("bad", &UserSettingsPatch::default()),
        Err(SettingsError::Io(_))
    ));

    // Atomic write failure: make the users dir read-only.
    let is_root = running_as_root();
    let ro_dir = tmp.path().join("rodir");
    std::fs::create_dir_all(&ro_dir).unwrap();
    let ro_store = SettingsStore::new(&ro_dir);
    let ro_users = ro_store.users_dir();
    std::fs::create_dir_all(&ro_users).unwrap();
    let mut perms = std::fs::metadata(&ro_users).unwrap().permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        perms.set_mode(0o555);
    }
    std::fs::set_permissions(&ro_users, perms).unwrap();
    let res = ro_store.patch("alice", &UserSettingsPatch::default());
    // Restore permissions before asserting so TempDir cleanup works.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut p = std::fs::metadata(&ro_users).unwrap().permissions();
        p.set_mode(0o755);
        std::fs::set_permissions(&ro_users, p).unwrap();
    }
    if !is_root {
        assert!(matches!(res, Err(SettingsError::Io(_))), "got {res:?}");
    } else {
        eprintln!("skipping read-only users-dir assertion: running as root bypasses chmod");
    }
}

// ───────────────────────────────────────────────────────────────────────────
// ConfigStore
// ───────────────────────────────────────────────────────────────────────────

#[test]
fn config_store_edge_cases_and_failures() {
    // Both lock accessors refer to the same static mutex.
    assert!(std::ptr::eq(config_file_lock(), config_file_lock()));
    {
        let _g = lock_config_file();
    }

    let tmp = tempfile::tempdir().unwrap();

    // Missing file errors / fallback behavior.
    let missing = tmp.path().join("missing.toml");
    let store = ConfigStore::new(&missing);
    assert!(matches!(store.read_raw(), Err(CoreError::Config(_))));
    assert_eq!(store.read_raw_or("fallback").unwrap(), "fallback");
    // read error other than NotFound -> Err.
    let dir_as_file = tmp.path().join("as_dir");
    std::fs::create_dir_all(&dir_as_file).unwrap();
    let dir_store = ConfigStore::new(&dir_as_file);
    assert!(matches!(dir_store.read_raw_or("x"), Err(CoreError::Config(_))));

    // with_locked_mut_or uses fallback for missing file and propagates closure errors.
    let appended = store
        .with_locked_mut_or("[framework]\nhttp_addr = \"127.0.0.1:9000\"\n", |base| {
            assert!(base.contains("127.0.0.1:9000"));
            Ok((format!("{base}# extra\n"), 42))
        })
        .unwrap();
    assert_eq!(appended, 42);
    assert!(store.load().unwrap().framework.http_addr == "127.0.0.1:9000");
    let err = store
        .with_locked_mut(|_| Err::< (String, ()), _>(CoreError::Config("closure".into())))
        .unwrap_err();
    assert!(matches!(err, CoreError::Config(_)));

    // Parent path blocked by a regular file -> directory creation error.
    let blocker = tmp.path().join("blocker");
    std::fs::write(&blocker, b"x").unwrap();
    let blocked = ConfigStore::new(blocker.join("sub/config.toml"));
    assert!(matches!(
        blocked.write_raw("[framework]\nhttp_addr = \"127.0.0.1:9000\"\n"),
        Err(CoreError::Config(_))
    ));

    // Target path is a directory -> rename fails and temp file is cleaned up.
    let target_dir = tmp.path().join("target_dir");
    std::fs::create_dir_all(target_dir.join("config.toml")).unwrap();
    let target_store = ConfigStore::new(target_dir.join("config.toml"));
    let err = target_store
        .write_raw("[framework]\nhttp_addr = \"127.0.0.1:9000\"\n")
        .unwrap_err();
    assert!(matches!(err, CoreError::Config(_)));
    let leftovers: Vec<_> = std::fs::read_dir(&target_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".tmp"))
        .collect();
    assert!(leftovers.is_empty(), "leftover tmp files: {leftovers:?}");

    // Backup write failure (backup path is a directory) only warns; main write succeeds.
    let main_dir = tmp.path().join("main");
    std::fs::create_dir_all(&main_dir).unwrap();
    let main_path = main_dir.join("config.toml");
    let main_store = ConfigStore::new(&main_path);
    main_store
        .write_raw("[framework]\nhttp_addr = \"127.0.0.1:9001\"\n")
        .unwrap();
    std::fs::create_dir_all(main_store.backup_path()).unwrap();
    main_store
        .write_raw("[framework]\nhttp_addr = \"127.0.0.1:9002\"\n")
        .unwrap();
    assert_eq!(main_store.load().unwrap().framework.http_addr, "127.0.0.1:9002");
    // restore_backup fails when the backup cannot be read.
    assert!(matches!(main_store.restore_backup(), Err(CoreError::Config(_))));
    // Restore from a missing backup also errors.
    let no_bak = ConfigStore::new(tmp.path().join("nobak.toml"));
    assert!(matches!(no_bak.restore_backup(), Err(CoreError::Config(_))));
}

// ───────────────────────────────────────────────────────────────────────────
// Logging
// ───────────────────────────────────────────────────────────────────────────

#[test]
fn logging_rotation_sink_and_paths() {
    let tmp = tempfile::tempdir().unwrap();

    // Default/explicit log dir resolution.
    assert_eq!(
        default_log_dir_from(Ok(PathBuf::from("/usr/bin/app"))),
        PathBuf::from("/usr/bin/logs")
    );
    assert_eq!(
        default_log_dir_from(Ok(PathBuf::from("app"))),
        PathBuf::from("logs")
    );
    assert_eq!(default_log_dir_from(Err(std::io::Error::other("x"))), PathBuf::from("logs"));
    let mut cfg = LoggingConfig::default();
    assert_eq!(
        resolve_log_dir(&cfg),
        default_log_dir_from(std::env::current_exe())
    );
    cfg.dir = Some("   ".into());
    assert_eq!(
        resolve_log_dir(&cfg),
        default_log_dir_from(std::env::current_exe())
    );
    cfg.dir = Some(" /tmp/custom-logs ".into());
    assert_eq!(resolve_log_dir(&cfg), PathBuf::from("/tmp/custom-logs"));
    assert_eq!(
        server_log_path(Path::new("/root")),
        PathBuf::from("/root/server/server.log")
    );
    assert_eq!(
        bus_log_path(Path::new("/root")),
        PathBuf::from("/root/bus/bus.jsonl")
    );

    // Manual rotation.
    let active = tmp.path().join("manual.log");
    std::fs::write(&active, b"one").unwrap();
    rotate_files(&active, 2).unwrap();
    assert!(!active.exists());
    assert_eq!(std::fs::read(&tmp.path().join("manual.log.1")).unwrap(), b"one");
    std::fs::write(&active, b"two").unwrap();
    rotate_files(&active, 2).unwrap();
    assert_eq!(std::fs::read(&tmp.path().join("manual.log.1")).unwrap(), b"two");
    assert_eq!(std::fs::read(&tmp.path().join("manual.log.2")).unwrap(), b"one");
    std::fs::write(&active, b"three").unwrap();
    rotate_files(&active, 2).unwrap();
    assert_eq!(std::fs::read(&tmp.path().join("manual.log.2")).unwrap(), b"two");
    std::fs::write(&active, b"four").unwrap();
    // max_files == 0 just removes the active file (twice: second is a no-op).
    rotate_files(&active, 0).unwrap();
    assert!(!active.exists());
    rotate_files(&active, 0).unwrap();

    // RotatingFile size rotation (1 MiB).
    let rot_path = tmp.path().join("rot/active.log");
    let rf = RotatingFile::new(&rot_path, 1, 2);
    assert_eq!(rf.path(), rot_path.as_path());
    let big = vec![b'a'; 600 * 1024];
    rf.write_line(&big).unwrap();
    rf.write_line(&big).unwrap();
    assert_eq!(std::fs::metadata(&rot_path).unwrap().len(), big.len() as u64);
    assert_eq!(
        std::fs::metadata(tmp.path().join("rot/active.log.1")).unwrap().len(),
        big.len() as u64
    );

    // max_file_mb == 0 disables rotation.
    let no_rot_path = tmp.path().join("norot.log");
    let no_rot = RotatingFile::new(&no_rot_path, 0, 2);
    no_rot.write_line(&big).unwrap();
    no_rot.write_line(&big).unwrap();
    assert_eq!(
        std::fs::metadata(&no_rot_path).unwrap().len(),
        (big.len() * 2) as u64
    );
    assert!(!tmp.path().join("norot.log.1").exists());

    // LogSink failing -> lost counter -> recovery.
    let blocker = tmp.path().join("blocker");
    std::fs::write(&blocker, b"x").unwrap();
    let sink = LogSink::new("test sink", RotatingFile::new(blocker.join("logs/x.log"), 1, 2));
    sink.write_line(b"a\n");
    assert_eq!(sink.lost_records(), 1);
    sink.write_line(b"b\n");
    assert_eq!(sink.lost_records(), 2);
    std::fs::remove_file(&blocker).unwrap();
    sink.write_line(b"c\n");
    assert_eq!(sink.lost_records(), 2);
    assert_eq!(
        std::fs::read(blocker.join("logs/x.log")).unwrap(),
        b"c\n"
    );
}

#[test]
fn logging_redaction_naming_and_cleanup() {
    let mut v = json!({
        "password": "p",
        "nested": {"Authorization": "Bearer abc", "note": "ok"},
        "arr": [{"token": "t"}, "Basic xyz", "plain", 7],
        "normal": 42,
    });
    redact_payload(&mut v);
    assert_eq!(v["password"], REDACTED);
    assert_eq!(v["nested"]["Authorization"], REDACTED);
    assert_eq!(v["nested"]["note"], "ok");
    assert_eq!(v["arr"][0]["token"], REDACTED);
    assert_eq!(v["arr"][1], REDACTED);
    assert_eq!(v["arr"][2], "plain");
    assert_eq!(v["arr"][3], 7);
    assert_eq!(v["normal"], 42);

    assert!(is_sensitive_key("X-Api-Key"));
    assert!(is_sensitive_key("Password"));
    assert!(is_sensitive_key("pass"));
    assert!(is_sensitive_key("session_id"));
    assert!(!is_sensitive_key("username"));
    assert!(!is_sensitive_key("passphrase"));

    assert_eq!(parse_rotated_name("server.log.3"), Some(3));
    assert_eq!(parse_rotated_name("bus.jsonl.1"), Some(1));
    assert_eq!(parse_rotated_name("server.log"), None);
    assert_eq!(parse_rotated_name("server.log.x"), None);
    assert_eq!(parse_rotated_name("server.log."), None);
    assert_eq!(parse_rotated_name("other.txt.2"), None);

    let mut cfg = LoggingConfig::default();
    cfg.retention_days = 0;
    cfg.max_total_mb = 0;
    let policy = RetentionPolicy::from_config(&cfg);
    assert!(policy.retention.is_none());
    assert!(policy.max_total_bytes.is_none());
    cfg.retention_days = 2;
    cfg.max_total_mb = 3;
    let policy = RetentionPolicy::from_config(&cfg);
    assert_eq!(policy.retention, Some(Duration::from_secs(2 * 86_400)));
    assert_eq!(policy.max_total_bytes, Some(3 * 1024 * 1024));

    // Cleanup: expired rotated files are removed, active file kept.
    let tmp = tempfile::tempdir().unwrap();
    let server_dir = tmp.path().join("server");
    std::fs::create_dir_all(&server_dir).unwrap();
    let active = server_dir.join("server.log");
    let rot1 = server_dir.join("server.log.1");
    let rot2 = server_dir.join("server.log.2");
    std::fs::write(&active, b"active").unwrap();
    std::fs::write(&rot1, b"rotated-one").unwrap();
    std::fs::write(&rot2, b"rotated-two").unwrap();

    let none_policy = RetentionPolicy {
        retention: None,
        max_total_bytes: None,
    };
    let report = cleanup(tmp.path(), &none_policy, SystemTime::now());
    assert_eq!(report.deleted_expired, 0);
    assert_eq!(report.deleted_for_size, 0);
    assert_eq!(report.bytes_freed, 0);
    assert!(!report.over_cap_with_active);
    assert_eq!(report.total_bytes_after, 28);

    let expiry_policy = RetentionPolicy {
        retention: Some(Duration::from_secs(3600)),
        max_total_bytes: None,
    };
    let future = SystemTime::now() + Duration::from_secs(7200);
    let report = cleanup(tmp.path(), &expiry_policy, future);
    assert_eq!(report.deleted_expired, 2);
    assert_eq!(report.deleted_for_size, 0);
    assert!(report.bytes_freed > 0);
    assert!(active.exists());
    assert!(!rot1.exists());
    assert!(!rot2.exists());

    // Over-cap with active file only: deletes all rotated candidates and flags it.
    let root2 = tmp.path().join("cap");
    std::fs::create_dir_all(root2.join("bus")).unwrap();
    let active2 = root2.join("bus/bus.jsonl");
    let c1 = root2.join("bus/bus.jsonl.1");
    let c2 = root2.join("bus/bus.jsonl.2");
    std::fs::write(&active2, b"12345").unwrap();
    std::fs::write(&c1, b"0123456789").unwrap();
    std::fs::write(&c2, b"x").unwrap();
    let cap_policy = RetentionPolicy {
        retention: None,
        max_total_bytes: Some(4),
    };
    let report = cleanup(&root2, &cap_policy, SystemTime::now());
    assert_eq!(report.deleted_for_size, 2);
    assert!(report.over_cap_with_active);
    assert_eq!(report.total_bytes_after, 5);
    assert!(active2.exists());
    assert!(!c1.exists());
    assert!(!c2.exists());

    // Cap satisfied without deleting anything.
    let ok_policy = RetentionPolicy {
        retention: None,
        max_total_bytes: Some(1024),
    };
    let report = cleanup(&root2, &ok_policy, SystemTime::now());
    assert_eq!(report.deleted_for_size, 0);
    assert!(!report.over_cap_with_active);
}

// ───────────────────────────────────────────────────────────────────────────
// AppContext / registry
// ───────────────────────────────────────────────────────────────────────────

struct CtxApp {
    ctx: Mutex<Option<AppContext>>,
    starts: AtomicUsize,
    stops: AtomicUsize,
}

impl CtxApp {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            ctx: Mutex::new(None),
            starts: AtomicUsize::new(0),
            stops: AtomicUsize::new(0),
        })
    }
}

impl App for CtxApp {
    fn manifest(&self) -> AppManifest {
        AppManifest {
            name: "ctxapp",
            version: "1.0",
            description: "ctx capture",
            http_prefix: Some("/api/ctxapp"),
            ui_prefix: None,
            nav_label: "",
            nav_icon: "",
            show_in_nav: false,
            subscriptions: &["ctx.ping"],
            publishes: &[],
        }
    }

    fn start(&self, ctx: AppContext) -> Result<(), CoreError> {
        self.starts.fetch_add(1, Ordering::SeqCst);
        *self.ctx.lock().unwrap() = Some(ctx);
        Ok(())
    }

    fn stop(&self) {
        self.stops.fetch_add(1, Ordering::SeqCst);
    }
}

#[test]
fn app_context_helpers_and_registry_misc() {
    let tmp = tempfile::tempdir().unwrap();
    let config_path = tmp.path().join("config.toml");
    let bus = MessageBus::new();
    let config = Arc::new(FrameworkConfig::default());
    let users = UserStore::new(vec![], vec![], vec![], None, String::new());
    users.complete_setup("adminpass123").unwrap();
    let api_key = users
        .create_api_key("ctx", "admin", None)
        .expect("create api key");
    let shares = ShareStore::from_config(&config, None);

    let registry = AppRegistry::new(
        bus.clone(),
        config.clone(),
        users.clone(),
        config_path.clone(),
        shares.clone(),
    );
    assert_eq!(registry.config_path(), config_path.as_path());
    assert_eq!(registry.config_dir(), tmp.path());

    let app = CtxApp::new();
    registry.register(app.clone()).unwrap();
    assert_eq!(app.starts.load(Ordering::SeqCst), 1);
    assert!(matches!(
        registry.register(app.clone()),
        Err(CoreError::AppAlreadyRegistered(_))
    ));

    // AppContext helpers.
    let ctx = app.ctx.lock().unwrap().clone().expect("context captured");
    assert_eq!(ctx.config_dir(), tmp.path());
    let rx = bus.sub("ctx.topic");
    ctx.publish("ctxapp", "ctx.topic", json!({"n": 1}));
    let msg = rx.recv_timeout(Duration::from_secs(2)).unwrap();
    assert_eq!(msg.topic, "ctx.topic");
    assert_eq!(msg.payload["n"], 1);
    let auth = ctx.authenticate(&api_key).expect("api key auth");
    assert_eq!(auth.username, "admin");
    assert!(auth.is_admin());
    assert!(ctx.authenticate("wrong").is_none());

    // Default on_message impl: deliver a subscribed event to the app thread.
    let ping_rx = bus.sub("ctx.ping");
    bus.publish("test", "ctx.ping", json!({"ok": true}));
    let _ = ping_rx.recv_timeout(Duration::from_secs(2)).unwrap();

    assert!(registry.get("ctxapp").is_some());
    assert_eq!(registry.manifests().len(), 1);
    assert_eq!(registry.all_app_infos().len(), 1);
    assert!(registry.app_info("ctxapp").is_some());
    assert!(registry.app_info("missing").is_none());

    // stop_all removes apps and invokes stop on running ones.
    let before_stops = app.stops.load(Ordering::SeqCst);
    registry.stop_all();
    assert!(registry.manifests().is_empty());
    assert!(registry.get("ctxapp").is_none());
    assert!(app.stops.load(Ordering::SeqCst) > before_stops);

    // config_dir with an existing directory or a relative path.
    let dir_registry = AppRegistry::new(
        bus.clone(),
        config.clone(),
        users.clone(),
        tmp.path().to_path_buf(),
        shares.clone(),
    );
    assert_eq!(dir_registry.config_dir(), tmp.path());
    let rel_registry = AppRegistry::new(
        bus,
        config,
        users,
        PathBuf::from("config.toml"),
        shares,
    );
    assert_eq!(rel_registry.config_dir(), PathBuf::from("."));
}
