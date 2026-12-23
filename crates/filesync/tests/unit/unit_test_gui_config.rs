use super::*;
use std::path::PathBuf;

fn sample_share(name: &str, server: &str, local: &str) -> GuiShareConfig {
    GuiShareConfig {
        name: name.into(),
        server_addr: server.into(),
        local: PathBuf::from(local),
        share_id: String::new(),
        adopt: false,
    }
}

#[test]
fn is_complete_requires_at_least_one_share() {
    let cfg = GuiConfig::default();
    assert!(!cfg.is_complete());
}

#[test]
fn is_complete_empty_server_addr_returns_false() {
    let cfg = GuiConfig {
        shares: vec![sample_share("Docs", "", "/home/user/sync")],
        ..Default::default()
    };
    assert!(!cfg.is_complete());
}

#[test]
fn is_complete_empty_local_returns_false() {
    let cfg = GuiConfig {
        shares: vec![GuiShareConfig {
            name: "Docs".into(),
            server_addr: "localhost:9000".into(),
            local: PathBuf::new(),
            share_id: String::new(),
            adopt: false,
        }],
        ..Default::default()
    };
    assert!(!cfg.is_complete());
}

#[test]
fn is_complete_empty_name_returns_false() {
    let cfg = GuiConfig {
        shares: vec![sample_share("", "localhost:9000", "/sync")],
        ..Default::default()
    };
    assert!(!cfg.is_complete());
}

#[test]
fn is_complete_with_valid_share_returns_true() {
    let cfg = GuiConfig {
        shares: vec![sample_share("Docs", "localhost:9000", "/sync")],
        ..Default::default()
    };
    assert!(cfg.is_complete());
}

#[test]
fn is_complete_requires_all_shares_complete() {
    let cfg = GuiConfig {
        shares: vec![
            sample_share("A", "host:1", "/a"),
            sample_share("B", "", "/b"),
        ],
        ..Default::default()
    };
    assert!(!cfg.is_complete());
}

#[test]
fn default_has_no_shares() {
    let cfg = GuiConfig::default();
    assert!(cfg.shares.is_empty());
    assert!(cfg.exclude_patterns.is_empty());
    assert!(cfg.exclude_regex.is_empty());
    assert!(cfg.log_level.is_none());
}

#[test]
fn toml_round_trip_preserves_shares() {
    let original = GuiConfig {
        server_url: "http://192.168.1.100:9000".into(),
        shares: vec![GuiShareConfig {
            name: "Docs".into(),
            server_addr: "192.168.1.100:9000".into(),
            local: PathBuf::from("/data/sync"),
            share_id: "share-123".into(),
            adopt: true,
        }],
        exclude_patterns: vec!["*.tmp".into()],
        exclude_regex: vec![r".*\.bak$".into()],
        log_level: Some("debug".into()),
    };
    let text = toml::to_string_pretty(&original).unwrap();
    let loaded: GuiConfig = toml::from_str(&text).unwrap();
    assert_eq!(loaded, original);
    assert_eq!(loaded.shares[0].name, "Docs");
    assert_eq!(loaded.shares[0].server_addr, "192.168.1.100:9000");
    assert_eq!(loaded.shares[0].local, PathBuf::from("/data/sync"));
    assert_eq!(loaded.shares[0].share_id, "share-123");
    assert!(loaded.shares[0].adopt);
}

#[test]
fn multiple_shares_round_trip() {
    let original = GuiConfig {
        shares: vec![
            sample_share("Alpha", "host:1", "/alpha"),
            sample_share("Beta", "host:2", "/beta"),
        ],
        ..Default::default()
    };
    let text = toml::to_string_pretty(&original).unwrap();
    let loaded: GuiConfig = toml::from_str(&text).unwrap();
    assert_eq!(loaded.shares.len(), 2);
    assert_eq!(loaded.shares[1].name, "Beta");
}

#[test]
fn parses_shares_array_of_tables_with_defaults() {
    let toml_str = r#"
[[shares]]
name = "Docs"
server_addr = "localhost:9000"
local = "/sync"
"#;
    let cfg: GuiConfig = toml::from_str(toml_str).unwrap();
    assert!(cfg.is_complete());
    assert_eq!(cfg.shares[0].share_id, "");
    assert!(!cfg.shares[0].adopt);
}

#[test]
fn serialized_toml_contains_shares_and_no_auth_token_or_sync_root() {
    let cfg = GuiConfig {
        shares: vec![sample_share("Docs", "myserver:1234", "/s")],
        ..Default::default()
    };
    let text = toml::to_string_pretty(&cfg).unwrap();
    assert!(text.contains("[[shares]]"), "toml: {text}");
    assert!(text.contains("name"));
    assert!(text.contains("server_addr"));
    assert!(text.contains("local"));
    assert!(text.contains("share_id"));
    assert!(text.contains("adopt"));
    assert!(!text.contains("auth_token"), "auth_token must be removed");
    assert!(!text.contains("sync_root"), "sync_root must be removed");
    assert!(!text.contains("root ="), "single root must be removed");
}

#[test]
fn primary_local_returns_first_share_local() {
    let cfg = GuiConfig {
        shares: vec![
            sample_share("A", "h:1", "/first"),
            sample_share("B", "h:2", "/second"),
        ],
        ..Default::default()
    };
    assert_eq!(cfg.primary_local(), Some(&PathBuf::from("/first")));
    assert_eq!(GuiConfig::default().primary_local(), None);
}

#[test]
fn to_toml_string_and_from_toml_str_round_trip() {
    let original = GuiConfig {
        server_url: "http://10.0.0.2:9000".into(),
        shares: vec![
            GuiShareConfig {
                name: "Docs".into(),
                server_addr: "192.168.1.100:9000".into(),
                local: PathBuf::from("/data/sync"),
                share_id: "share-123".into(),
                adopt: true,
            },
            sample_share("Photos", "host:2", "/photos"),
        ],
        exclude_patterns: vec!["*.tmp".into()],
        exclude_regex: vec![r".*\.bak$".into()],
        log_level: Some("debug".into()),
    };

    let text = original.to_toml_string().unwrap();
    let loaded = GuiConfig::from_toml_str(&text).unwrap();
    assert_eq!(loaded, original);
}

#[test]
fn to_toml_string_is_pretty_serialized() {
    let cfg = GuiConfig {
        shares: vec![sample_share("Docs", "myserver:1234", "/s")],
        ..Default::default()
    };
    let text = cfg.to_toml_string().unwrap();
    assert!(text.contains("[[shares]]"), "toml: {text}");
    assert_eq!(GuiConfig::from_toml_str(&text).unwrap(), cfg);
}

#[test]
fn from_toml_str_reports_parse_errors() {
    assert!(GuiConfig::from_toml_str("[[shares]\nbroken = ").is_err());
    assert!(GuiConfig::from_toml_str("shares = \"not-an-array\"").is_err());
}

#[test]
fn validate_for_settings_accepts_valid_multi_share_config() {
    for level in [None, Some("error"), Some("warn"), Some("info"), Some("debug"), Some("trace")] {
        let cfg = GuiConfig {
            shares: vec![
                sample_share("Docs", "localhost:9000", "/sync/docs"),
                sample_share("Photos", "host:9001", "/sync/photos"),
            ],
            log_level: level.map(Into::into),
            ..Default::default()
        };
        assert!(cfg.validate_for_settings().is_ok(), "level={level:?}");
    }
}

#[test]
fn validate_for_settings_rejects_empty_share_list() {
    let err = GuiConfig::default().validate_for_settings().unwrap_err();
    assert!(!err.is_empty());
    assert!(err.to_lowercase().contains("share"), "unexpected: {err}");
}

#[test]
fn validate_for_settings_rejects_blank_fields() {
    let blank_name = GuiConfig {
        shares: vec![sample_share("  ", "localhost:9000", "/sync")],
        ..Default::default()
    };
    assert!(blank_name.validate_for_settings().is_err());

    let blank_server = GuiConfig {
        shares: vec![sample_share("Docs", "   ", "/sync")],
        ..Default::default()
    };
    assert!(blank_server.validate_for_settings().is_err());

    let blank_local = GuiConfig {
        shares: vec![sample_share("Docs", "localhost:9000", "   ")],
        ..Default::default()
    };
    assert!(blank_local.validate_for_settings().is_err());
}

#[test]
fn validate_for_settings_rejects_duplicate_share_names() {
    let cfg = GuiConfig {
        shares: vec![
            sample_share("Docs", "host:1", "/a"),
            sample_share("Docs", "host:2", "/b"),
        ],
        ..Default::default()
    };
    let err = cfg.validate_for_settings().unwrap_err();
    assert!(err.contains("Duplicate"), "unexpected: {err}");

    let trimmed_duplicate = GuiConfig {
        shares: vec![
            sample_share("Docs", "host:1", "/a"),
            sample_share("  Docs  ", "host:2", "/b"),
        ],
        ..Default::default()
    };
    assert!(trimmed_duplicate.validate_for_settings().is_err());
}

#[test]
fn validate_for_settings_rejects_invalid_log_level() {
    for bad in ["verbose", "INFO", "Debug", "warning", ""] {
        let cfg = GuiConfig {
            shares: vec![sample_share("Docs", "localhost:9000", "/sync")],
            log_level: Some(bad.into()),
            ..Default::default()
        };
        assert!(cfg.validate_for_settings().is_err(), "level={bad:?}");
    }
}

#[test]
fn gui_share_converts_to_app_share_config() {
    let g = GuiShareConfig {
        name: "Docs".into(),
        server_addr: "h:1".into(),
        local: PathBuf::from("/x"),
        share_id: "s1".into(),
        adopt: true,
    };
    let a = g.to_app_config();
    assert_eq!(a.name, "Docs");
    assert_eq!(a.server_addr, "h:1");
    assert_eq!(a.local, PathBuf::from("/x"));
    assert_eq!(a.share_id, "s1");
    assert!(a.adopt);
    assert_eq!(GuiShareConfig::from(&a), g);
}

// ─── server_url, sync addr, load status, migration and safe saves ──────────

use std::fs;
use tempfile::TempDir;

fn valid_cfg() -> GuiConfig {
    GuiConfig {
        server_url: "http://localhost:9000".into(),
        shares: vec![sample_share("Docs", "localhost:7878", "/sync")],
        ..Default::default()
    }
}

#[test]
fn server_url_defaults_empty_and_is_omitted_when_empty() {
    let cfg = GuiConfig {
        shares: vec![sample_share("Docs", "localhost:7878", "/sync")],
        ..Default::default()
    };
    assert_eq!(cfg.server_url, "");
    let text = cfg.to_toml_string().unwrap();
    assert!(!text.contains("server_url"), "{text}");
    assert_eq!(GuiConfig::from_toml_str(&text).unwrap(), cfg);

    let with_url = valid_cfg();
    let text = with_url.to_toml_string().unwrap();
    assert!(text.contains("server_url = \"http://localhost:9000\""), "{text}");
    assert_eq!(GuiConfig::from_toml_str(&text).unwrap(), with_url);
}

#[test]
fn validate_server_url_accepts_and_normalizes_http_and_https() {
    assert_eq!(
        validate_server_url("http://192.168.1.10:9000").unwrap(),
        "http://192.168.1.10:9000"
    );
    assert_eq!(
        validate_server_url("  https://example.com/  ").unwrap(),
        "https://example.com"
    );
    assert_eq!(
        validate_server_url("http://host:9000/base/").unwrap(),
        "http://host:9000/base"
    );
    assert_eq!(
        validate_server_url("http://[::1]:9000/").unwrap(),
        "http://[::1]:9000"
    );
}

#[test]
fn validate_server_url_rejects_missing_scheme_host_whitespace_and_control() {
    for bad in [
        "",
        "   ",
        "192.168.1.10:9000",
        "ftp://host",
        "http://",
        "http:///path",
        "http://:9000",
        "http://ho st:9000",
        "http://host\t:9000",
        "http://host\n:9000",
        "https://[::1",
    ] {
        assert!(validate_server_url(bad).is_err(), "should reject {bad:?}");
    }
}

#[test]
fn validate_for_settings_validates_server_url_when_non_empty() {
    let mut cfg = valid_cfg();
    assert!(cfg.validate_for_settings().is_ok());
    cfg.server_url = String::new();
    assert!(cfg.validate_for_settings().is_ok());
    cfg.server_url = "http://host:9000/".into();
    assert!(cfg.validate_for_settings().is_ok());
    cfg.server_url = "host:9000".into();
    let err = cfg.validate_for_settings().unwrap_err();
    assert!(err.contains("Server URL"), "unexpected: {err}");
    assert!(!cfg.is_complete());
}

#[test]
fn derive_sync_addr_uses_host_and_7878() {
    assert_eq!(derive_sync_addr("http://192.168.1.10:9000"), "192.168.1.10:7878");
    assert_eq!(derive_sync_addr("https://example.com/"), "example.com:7878");
    assert_eq!(derive_sync_addr("http://host:9000/base"), "host:7878");
    assert_eq!(derive_sync_addr("10.0.0.5:9000"), "10.0.0.5:7878");
    assert_eq!(derive_sync_addr("http://[::1]:9000"), "[::1]:7878");
    assert_eq!(derive_sync_addr("http://"), "");
    assert_eq!(derive_sync_addr("   "), "");
}

#[test]
fn validate_sync_addr_requires_host_and_numeric_port() {
    assert_eq!(validate_sync_addr(" 192.168.1.10:7878 ").unwrap(), "192.168.1.10:7878");
    assert_eq!(validate_sync_addr("localhost:1").unwrap(), "localhost:1");
    assert_eq!(validate_sync_addr("[::1]:7878").unwrap(), "[::1]:7878");
    for bad in [
        "",
        "   ",
        "host",
        ":7878",
        "host:",
        "host:0",
        "host:abc",
        "host:7878/x",
        "http://host:7878",
        "ho st:7878",
    ] {
        assert!(validate_sync_addr(bad).is_err(), "should reject {bad:?}");
    }
}

#[test]
fn load_status_missing_when_file_absent() {
    let tmp = TempDir::new().unwrap();
    assert_eq!(GuiConfig::load_status_from_dir(tmp.path()), ConfigLoad::Missing);
}

#[test]
fn load_status_valid_for_current_config() {
    let tmp = TempDir::new().unwrap();
    let cfg = valid_cfg();
    fs::create_dir_all(tmp.path()).unwrap();
    let raw = cfg.to_toml_string().unwrap();
    fs::write(GuiConfig::config_path_in(tmp.path()), &raw).unwrap();
    assert_eq!(
        GuiConfig::load_status_from_dir(tmp.path()),
        ConfigLoad::Valid(cfg)
    );
    assert_eq!(
        fs::read_to_string(GuiConfig::config_path_in(tmp.path())).unwrap(),
        raw
    );
}

#[test]
fn load_status_invalid_leaves_file_untouched_and_reports_details() {
    let tmp = TempDir::new().unwrap();
    let path = GuiConfig::config_path_in(tmp.path());

    let bad_toml = "[[shares]\nbroken = ";
    fs::write(&path, bad_toml).unwrap();
    match GuiConfig::load_status_from_dir(tmp.path()) {
        ConfigLoad::Invalid { path: p, message, raw } => {
            assert_eq!(p, path);
            assert!(message.contains("Invalid TOML"), "{message}");
            assert_eq!(raw, bad_toml);
        }
        other => panic!("expected Invalid, got {other:?}"),
    }
    assert_eq!(fs::read_to_string(&path).unwrap(), bad_toml);

    let no_shares = "server_url = \"http://host:9000\"\nexclude_patterns = []\n";
    fs::write(&path, no_shares).unwrap();
    match GuiConfig::load_status_from_dir(tmp.path()) {
        ConfigLoad::Invalid { message, raw, .. } => {
            assert!(message.contains("At least one share"), "{message}");
            assert_eq!(raw, no_shares);
        }
        other => panic!("expected Invalid, got {other:?}"),
    }
    assert_eq!(fs::read_to_string(&path).unwrap(), no_shares);

    let bad_url = "server_url = \"host:9000\"\n[[shares]]\nname = \"Docs\"\nserver_addr = \"h:1\"\nlocal = \"/sync\"\n";
    fs::write(&path, bad_url).unwrap();
    match GuiConfig::load_status_from_dir(tmp.path()) {
        ConfigLoad::Invalid { message, raw, .. } => {
            assert!(message.contains("Server URL"), "{message}");
            assert_eq!(raw, bad_url);
        }
        other => panic!("expected Invalid, got {other:?}"),
    }
    assert_eq!(fs::read_to_string(&path).unwrap(), bad_url);
}

#[test]
fn load_status_migrates_legacy_config_with_backup() {
    let tmp = TempDir::new().unwrap();
    let raw = r#"server_addr = "192.168.1.10:7878"
sync_root = "/home/user/sync"
auth_token = "legacy-secret"
exclude_patterns = ["*.tmp", "node_modules"]
exclude_regex = ["\\.bak$"]
log_level = "debug"
"#;
    let path = GuiConfig::config_path_in(tmp.path());
    fs::write(&path, raw).unwrap();

    let loaded = match GuiConfig::load_status_from_dir(tmp.path()) {
        ConfigLoad::Valid(cfg) => cfg,
        other => panic!("expected migrated Valid, got {other:?}"),
    };
    assert_eq!(loaded.server_url, "");
    assert_eq!(loaded.shares.len(), 1);
    let share = &loaded.shares[0];
    assert_eq!(share.name, "default");
    assert_eq!(share.server_addr, "192.168.1.10:7878");
    assert_eq!(share.local, PathBuf::from("/home/user/sync"));
    assert_eq!(share.share_id, "");
    assert!(!share.adopt);
    assert_eq!(loaded.exclude_patterns, vec!["*.tmp", "node_modules"]);
    assert_eq!(loaded.exclude_regex, vec![r"\.bak$"]);
    assert_eq!(loaded.log_level.as_deref(), Some("debug"));

    let backup = tmp.path().join("config.toml.bak");
    assert_eq!(fs::read_to_string(&backup).unwrap(), raw);

    let rewritten = fs::read_to_string(&path).unwrap();
    assert!(!rewritten.contains("auth_token"), "{rewritten}");
    assert!(!rewritten.contains("sync_root"), "{rewritten}");
    let reparsed = GuiConfig::from_toml_str(&rewritten).unwrap();
    assert_eq!(reparsed, loaded);

    // A second load sees the migrated current config and does not re-backup.
    assert_eq!(
        GuiConfig::load_status_from_dir(tmp.path()),
        ConfigLoad::Valid(loaded)
    );
    assert_eq!(fs::read_to_string(&backup).unwrap(), raw);
}

#[test]
fn load_status_treats_invalid_legacy_as_invalid_without_overwriting() {
    let tmp = TempDir::new().unwrap();
    let path = GuiConfig::config_path_in(tmp.path());
    for raw in [
        "server_addr = \"h:7878\"\nsync_root = \"   \"\n",
        "server_addr = \"h:7878\"\nsync_root = \"/sync\"\nlog_level = \"verbose\"\n",
    ] {
        fs::write(&path, raw).unwrap();
        match GuiConfig::load_status_from_dir(tmp.path()) {
            ConfigLoad::Invalid { message, raw: got, .. } => {
                assert!(!message.is_empty());
                assert_eq!(got, raw);
            }
            other => panic!("expected Invalid, got {other:?}"),
        }
        assert_eq!(fs::read_to_string(&path).unwrap(), raw);
        assert!(!tmp.path().join("config.toml.bak").exists());
    }
}

#[test]
fn save_to_dir_creates_backup_on_change_and_keeps_first() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    let cfg1 = valid_cfg();
    cfg1.save_to_dir(dir).unwrap();
    let path = GuiConfig::config_path_in(dir);
    assert_eq!(GuiConfig::from_toml_str(&fs::read_to_string(&path).unwrap()).unwrap(), cfg1);
    assert!(!dir.join("config.toml.bak").exists());

    let mut cfg2 = cfg1.clone();
    cfg2.shares[0].local = PathBuf::from("/sync-two");
    cfg2.save_to_dir(dir).unwrap();
    let first_rendered = cfg1.to_toml_string().unwrap();
    assert_eq!(
        fs::read_to_string(dir.join("config.toml.bak")).unwrap(),
        first_rendered
    );
    let rendered2 = fs::read_to_string(&path).unwrap();
    assert_eq!(GuiConfig::from_toml_str(&rendered2).unwrap(), cfg2);
    let names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        names.iter().all(|n| !n.contains(".tmp-")),
        "temp files left behind: {names:?}"
    );

    // Saving identical content does not touch the file or backup.
    cfg2.save_to_dir(dir).unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), rendered2);
    assert_eq!(
        fs::read_to_string(dir.join("config.toml.bak")).unwrap(),
        first_rendered
    );

    // Further changes keep the first backup.
    let mut cfg3 = cfg2.clone();
    cfg3.server_url = "http://other:8000".into();
    cfg3.save_to_dir(dir).unwrap();
    assert_eq!(
        fs::read_to_string(dir.join("config.toml.bak")).unwrap(),
        first_rendered
    );
    assert_eq!(
        GuiConfig::from_toml_str(&fs::read_to_string(&path).unwrap()).unwrap(),
        cfg3
    );
}

#[test]
fn save_to_dir_preserves_unknown_top_level_keys() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    let path = GuiConfig::config_path_in(dir);
    let old = r#"custom_key = "keep me"
log_level = "debug"

[future_section]
enabled = true

[[shares]]
name = "Old"
server_addr = "old:1"
local = "/old"
"#;
    fs::write(&path, old).unwrap();
    let mut cfg = valid_cfg();
    cfg.exclude_patterns = vec!["*.log".into()];
    cfg.save_to_dir(dir).unwrap();

    let rendered = fs::read_to_string(&path).unwrap();
    let value: toml::Value = toml::from_str(&rendered).unwrap();
    let table = value.as_table().unwrap();
    assert_eq!(table.get("custom_key").and_then(|v| v.as_str()), Some("keep me"));
    assert_eq!(
        table
            .get("future_section")
            .and_then(|v| v.get("enabled"))
            .and_then(|v| v.as_bool()),
        Some(true)
    );
    assert!(!table.contains_key("log_level"), "known None key removed: {rendered}");
    let parsed = GuiConfig::from_toml_str(&rendered).unwrap();
    assert_eq!(parsed, cfg);
    assert_eq!(fs::read_to_string(dir.join("config.toml.bak")).unwrap(), old);
}

#[test]
fn save_to_dir_backs_up_unparseable_existing_before_writing_from_struct() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    let path = GuiConfig::config_path_in(dir);
    let broken = "not = [valid";
    fs::write(&path, broken).unwrap();
    let cfg = valid_cfg();
    cfg.save_to_dir(dir).unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), cfg.to_toml_string().unwrap());
    assert_eq!(fs::read_to_string(dir.join("config.toml.bak")).unwrap(), broken);

    // With `.bak` already present, a second unparseable file still gets a
    // unique backup instead of being silently destroyed.
    let broken2 = "also = [broken";
    fs::write(&path, broken2).unwrap();
    let mut cfg2 = cfg.clone();
    cfg2.server_url = "http://second:9000".into();
    cfg2.save_to_dir(dir).unwrap();
    assert_eq!(fs::read_to_string(dir.join("config.toml.bak")).unwrap(), broken);
    let unique = fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .find(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            name.starts_with("config.toml.bak-")
        })
        .expect("unique backup");
    assert_eq!(fs::read_to_string(unique.path()).unwrap(), broken2);
    assert_eq!(
        GuiConfig::from_toml_str(&fs::read_to_string(&path).unwrap()).unwrap(),
        cfg2
    );
}

#[test]
fn save_raw_backs_up_previous_content_and_writes_exact_text() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    let path = GuiConfig::config_path_in(dir);
    let raw1 = "# old\nx = 1\n";
    let raw2 = "# new\nx = 2\n";
    let raw3 = "# newer\nx = 3\n";
    fs::write(&path, raw1).unwrap();
    GuiConfig::save_raw_to_dir(dir, raw2).unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), raw2);
    assert_eq!(fs::read_to_string(dir.join("config.toml.bak")).unwrap(), raw1);

    // Same content: no rewrite, backup unchanged.
    GuiConfig::save_raw_to_dir(dir, raw2).unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), raw2);
    assert_eq!(fs::read_to_string(dir.join("config.toml.bak")).unwrap(), raw1);

    GuiConfig::save_raw_to_dir(dir, raw3).unwrap();
    assert_eq!(fs::read_to_string(&path).unwrap(), raw3);
    assert_eq!(fs::read_to_string(dir.join("config.toml.bak")).unwrap(), raw1);
    let names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert!(names.iter().all(|n| !n.contains(".tmp-")), "{names:?}");
}

#[test]
fn backup_config_file_uses_bak_then_unique_timestamp_name() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path();
    let path = GuiConfig::config_path_in(dir);
    let raw = "first = true\n";
    fs::write(&path, raw).unwrap();
    let first = GuiConfig::backup_config_file(dir).unwrap();
    assert_eq!(first, dir.join("config.toml.bak"));
    assert_eq!(fs::read_to_string(&first).unwrap(), raw);

    let raw2 = "second = true\n";
    fs::write(&path, raw2).unwrap();
    let second = GuiConfig::backup_config_file(dir).unwrap();
    assert_ne!(second, first);
    let name = second.file_name().unwrap().to_string_lossy().into_owned();
    assert!(name.starts_with("config.toml.bak-"), "unexpected name {name}");
    assert_eq!(fs::read_to_string(&second).unwrap(), raw2);
    assert_eq!(fs::read_to_string(&first).unwrap(), raw);

    fs::remove_file(&path).unwrap();
    assert!(GuiConfig::backup_config_file(dir).is_err());
}

#[test]
fn render_config_with_existing_drops_removed_known_keys() {
    let existing = r#"custom = 42
auth_token = "drop-me"
server_url = "http://old:1"
log_level = "debug"
[[shares]]
name = "Old"
server_addr = "old:1"
local = "/old"
"#;
    let mut cfg = valid_cfg();
    cfg.server_url = String::new();
    cfg.log_level = None;
    let rendered = render_config_with_existing(Some(existing), &cfg).unwrap();
    let value: toml::Value = toml::from_str(&rendered).unwrap();
    let table = value.as_table().unwrap();
    assert_eq!(table.get("custom").and_then(|v| v.as_integer()), Some(42));
    assert!(!table.contains_key("server_url"));
    assert!(!table.contains_key("log_level"));
    assert!(!table.contains_key("auth_token"));
    assert_eq!(GuiConfig::from_toml_str(&rendered).unwrap(), cfg);
}
