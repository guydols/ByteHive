#![cfg(target_os = "linux")]

//! Config file path/load/save coverage using an isolated XDG config dir.

use bytehive_filesync::gui::config::{GuiConfig, GuiShareConfig, APP_NAME};
use std::path::PathBuf;
use tempfile::TempDir;

#[test]
fn config_dir_path_load_and_save_round_trip() {
    let tmp = TempDir::new().unwrap();
    let prev = std::env::var_os("XDG_CONFIG_HOME");
    std::env::set_var("XDG_CONFIG_HOME", tmp.path());

    let expected_dir = tmp.path().join(APP_NAME);
    assert_eq!(GuiConfig::config_dir(), expected_dir);
    assert_eq!(GuiConfig::config_path(), expected_dir.join("config.toml"));

    // Missing file -> None.
    assert!(GuiConfig::load().is_none());

    // Save creates the directory and round-trips through load().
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
    cfg.save().unwrap();
    assert!(GuiConfig::config_path().is_file());
    let loaded = GuiConfig::load().expect("saved config loads");
    assert_eq!(loaded, cfg);

    // Corrupt TOML -> None (fail closed for read, no panic).
    std::fs::write(GuiConfig::config_path(), b"[[shares]\nbroken = ").unwrap();
    assert!(GuiConfig::load().is_none());

    if let Some(p) = prev {
        std::env::set_var("XDG_CONFIG_HOME", p);
    } else {
        std::env::remove_var("XDG_CONFIG_HOME");
    }
}
