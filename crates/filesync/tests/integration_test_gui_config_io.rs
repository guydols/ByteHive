#![cfg(target_os = "linux")]

//! Config file path/load/save coverage using explicit temp directories
//! (no process-wide environment mutation).

use bytehive_filesync::gui::config::{GuiConfig, GuiShareConfig};
use std::path::PathBuf;
use tempfile::TempDir;

#[test]
fn config_dir_path_load_and_save_round_trip() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("config-root");
    let expected_path = dir.join("config.toml");
    assert_eq!(GuiConfig::config_path_in(&dir), expected_path);

    // Missing file -> None.
    assert!(GuiConfig::load_from_dir(&dir).is_none());

    // Save creates the directory and round-trips through load_from_dir().
    let cfg = GuiConfig {
        shares: vec![GuiShareConfig {
            name: "Docs".into(),
            server_addr: "127.0.0.1:9000".into(),
            local: PathBuf::from("/tmp/docs-local"),
            share_id: "s1".into(),
            adopt: true,
        }],
        exclude_patterns: vec!["*.tmp".into()],
        exclude_regex: vec![r"\.bak$".into()],
        log_level: Some("debug".into()),
    };
    cfg.save_to_dir(&dir).unwrap();
    assert!(expected_path.is_file());
    let loaded = GuiConfig::load_from_dir(&dir).expect("saved config loads");
    assert_eq!(loaded, cfg);

    // Corrupt TOML -> None (fail closed for read, no panic).
    std::fs::write(&expected_path, b"[[shares]\nbroken = ").unwrap();
    assert!(GuiConfig::load_from_dir(&dir).is_none());

    // A different root is independent of the first one.
    let other = tmp.path().join("other-root");
    assert!(GuiConfig::load_from_dir(&other).is_none());
    cfg.save_to_dir(&other).unwrap();
    assert_eq!(GuiConfig::load_from_dir(&other), Some(cfg));
}

#[test]
fn save_to_dir_reports_io_errors_for_blocked_root() {
    let tmp = TempDir::new().unwrap();
    let blocked = tmp.path().join("not-a-dir");
    std::fs::write(&blocked, b"file").unwrap();
    let err = GuiConfig::default().save_to_dir(&blocked).unwrap_err();
    assert!(
        matches!(
            err.kind(),
            std::io::ErrorKind::AlreadyExists | std::io::ErrorKind::NotADirectory
        ),
        "unexpected error kind: {err:?}"
    );
}
