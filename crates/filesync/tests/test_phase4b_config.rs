//! Phase 4b config: per-share `[[apps.filesync.shares]]`, local validation,
//! share-id cache write-back, and removal of root/auth_token.

use std::path::PathBuf;

use bytehive_core::config::FrameworkConfig;
use bytehive_filesync::app::{
    cache_share_id_in_config, validate_client_shares, ClientShareConfig, FileSyncConfig,
};

fn tmp_dir(label: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "bh_4b_cfg_{label}_{:x}",
        bytehive_filesync::timestamp_id()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn share(name: &str, server: &str, local: &PathBuf) -> ClientShareConfig {
    ClientShareConfig {
        name: name.into(),
        server_addr: server.into(),
        local: local.clone(),
        share_id: String::new(),
        adopt: false,
    }
}

#[test]
fn filesync_config_parses_per_share_array() {
    let dir = tmp_dir("parse");
    let a = dir.join("a");
    let b = dir.join("b");
    std::fs::create_dir_all(&a).unwrap();
    std::fs::create_dir_all(&b).unwrap();
    let toml_str = format!(
        r#"
mode = "client"
exclude_patterns = ["*.log"]

[[shares]]
name = "Docs"
server_addr = "127.0.0.1:7878"
local = {:?}

[[shares]]
name = "Media"
server_addr = "127.0.0.1:7878"
local = {:?}
share_id = "s2"
adopt = true
"#,
        a.display().to_string(),
        b.display().to_string()
    );
    let cfg: FileSyncConfig = toml::from_str(&toml_str).unwrap();
    assert_eq!(cfg.mode, "client");
    assert_eq!(cfg.shares.len(), 2);
    assert_eq!(cfg.shares[0].name, "Docs");
    assert_eq!(cfg.shares[0].share_id, "");
    assert!(!cfg.shares[0].adopt);
    assert_eq!(cfg.shares[1].share_id, "s2");
    assert!(cfg.shares[1].adopt);
    assert_eq!(cfg.exclude_patterns, vec!["*.log".to_string()]);
}

#[test]
fn full_framework_chain_parses_shares_and_ignores_removed_legacy_fields() {
    let dir = tmp_dir("chain");
    let a = dir.join("a");
    std::fs::create_dir_all(&a).unwrap();
    let toml_content = format!(
        r#"
[framework]
http_addr = "0.0.0.0:9000"

[apps.filesync]
mode = "client"
root = "/legacy/should/be/ignored"
server_addr = "legacy:1"
auth_token = "legacy-token"

[[apps.filesync.shares]]
name = "Docs"
server_addr = "127.0.0.1:7878"
local = {:?}
"#,
        a.display().to_string()
    );
    let fw: FrameworkConfig = toml::from_str(&toml_content).unwrap();
    let fs_cfg: FileSyncConfig = fw.app_config("filesync").get().unwrap();
    assert_eq!(fs_cfg.shares.len(), 1);
    assert_eq!(fs_cfg.shares[0].name, "Docs");
}

#[test]
fn validation_accepts_valid_non_overlapping_shares() {
    let dir = tmp_dir("valid");
    let a = dir.join("a");
    let b = dir.join("b");
    std::fs::create_dir_all(&a).unwrap();
    std::fs::create_dir_all(&b).unwrap();
    let out = validate_client_shares(&[
        share("Docs", "host:1", &a),
        share("Media", "host:1", &b),
    ])
    .unwrap();
    assert_eq!(out.len(), 2);
    assert_eq!(out[0].cfg.name, "Docs");
    assert_eq!(out[0].local, a);
}

#[test]
fn validation_rejects_empty_and_duplicate_names() {
    let dir = tmp_dir("names");
    let a = dir.join("a");
    let b = dir.join("b");
    std::fs::create_dir_all(&a).unwrap();
    std::fs::create_dir_all(&b).unwrap();
    assert!(validate_client_shares(&[]).is_err());
    assert!(validate_client_shares(&[share("", "h:1", &a)]).is_err());
    let err = validate_client_shares(&[
        share("Docs", "h:1", &a),
        share("docs", "h:1", &b),
    ])
    .unwrap_err();
    assert!(err.contains("duplicate"), "err: {err}");
}

#[test]
fn validation_rejects_relative_missing_and_symlink_locals() {
    let dir = tmp_dir("local");
    let missing = dir.join("missing");
    assert!(validate_client_shares(&[share("A", "h:1", &missing)]).is_err());

    assert!(validate_client_shares(&[share("A", "h:1", &PathBuf::from("relative"))]).is_err());

    let real = dir.join("real");
    std::fs::create_dir_all(&real).unwrap();
    let link = dir.join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let err = validate_client_shares(&[share("A", "h:1", &link)]).unwrap_err();
    assert!(err.contains("A"), "err: {err}");
}

#[test]
fn validation_rejects_bh_filesync_and_overlap() {
    let dir = tmp_dir("overlap");
    let a = dir.join("a");
    let nested = a.join("nested");
    let bh = dir.join(".bh_filesync");
    std::fs::create_dir_all(&nested).unwrap();
    std::fs::create_dir_all(&bh).unwrap();
    let err = validate_client_shares(&[share("A", "h:1", &bh)]).unwrap_err();
    assert!(err.contains(".bh_filesync"), "err: {err}");

    let err = validate_client_shares(&[
        share("A", "h:1", &a),
        share("B", "h:1", &nested),
    ])
    .unwrap_err();
    assert!(err.contains("overlap"), "err: {err}");

    let err = validate_client_shares(&[
        share("A", "h:1", &a),
        share("B", "h:1", &a),
    ])
    .unwrap_err();
    assert!(err.contains("overlap"), "err: {err}");
}

#[test]
fn cache_share_id_writes_back_to_toml_config_atomically() {
    let dir = tmp_dir("cache");
    let local = dir.join("local");
    std::fs::create_dir_all(&local).unwrap();
    let cfg_path = dir.join("config.toml");
    std::fs::write(
        &cfg_path,
        format!(
            r#"
[framework]
http_addr = "127.0.0.1:1"

[apps.filesync]
mode = "client"

[[apps.filesync.shares]]
name = "Docs"
server_addr = "127.0.0.1:7878"
local = {:?}
share_id = ""
adopt = false

[[apps.filesync.shares]]
name = "Other"
server_addr = "127.0.0.1:7878"
local = {:?}
share_id = "keep"
"#,
            local.display().to_string(),
            dir.join("other").display().to_string()
        ),
    )
    .unwrap();
    cache_share_id_in_config(&cfg_path, "Docs", "share-abc").unwrap();
    let fw = FrameworkConfig::load(&cfg_path).unwrap();
    let fs: FileSyncConfig = fw.app_config("filesync").get().unwrap();
    assert_eq!(fs.shares[0].share_id, "share-abc");
    assert_eq!(fs.shares[1].share_id, "keep");
    assert_eq!(fs.shares[0].name, "Docs");
    // Backup was produced by ConfigStore atomic write.
    assert!(cfg_path.with_file_name("config.toml.bak").exists());
    // Unknown share is an error and leaves the config untouched.
    let before = std::fs::read_to_string(&cfg_path).unwrap();
    assert!(cache_share_id_in_config(&cfg_path, "Missing", "x").is_err());
    assert_eq!(std::fs::read_to_string(&cfg_path).unwrap(), before);
}
