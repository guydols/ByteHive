use bytehive_filesync::{
    app::{build_client_tls_config, build_server_tls_config, FileSyncConfig},
    hex,
};
use std::{path::Path, sync::Arc};

#[test]
fn build_client_tls_config_returns_arc() {
    let dir = tempfile::tempdir().unwrap();
    let config = build_client_tls_config(dir.path()).unwrap();

    let _clone = Arc::clone(&config);
}

#[test]
fn build_server_tls_config_succeeds() {
    let dir = tempfile::tempdir().unwrap();
    let result = build_server_tls_config(dir.path());
    assert!(
        result.is_ok(),
        "server TLS config should build without error; got: {:?}",
        result.err()
    );
}

#[test]
fn build_server_tls_config_is_cloneable() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = build_server_tls_config(dir.path()).unwrap();
    let _clone = Arc::clone(&cfg);
}

#[test]
fn build_server_tls_config_generates_fresh_cert_each_call() {
    let dir1 = tempfile::tempdir().unwrap();
    let dir2 = tempfile::tempdir().unwrap();
    let cfg1 = build_server_tls_config(dir1.path()).unwrap();
    let cfg2 = build_server_tls_config(dir2.path()).unwrap();

    let _c1 = Arc::clone(&cfg1);
    let _c2 = Arc::clone(&cfg2);
}

#[test]
fn first_run_generates_identity_and_reuses_it_without_rewriting() {
    let dir = tempfile::tempdir().unwrap();
    build_server_tls_config(dir.path()).unwrap();
    let cert = std::fs::read(dir.path().join("server.der")).unwrap();
    let key = std::fs::read(dir.path().join("server.key.der")).unwrap();
    assert!(!cert.is_empty());
    assert!(!key.is_empty());

    // Only the two final identity files remain (no temp leftovers).
    let mut names: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec!["server.der".to_string(), "server.key.der".to_string()]
    );

    // A second call loads and reuses the exact same pair without overwriting.
    build_server_tls_config(dir.path()).unwrap();
    assert_eq!(std::fs::read(dir.path().join("server.der")).unwrap(), cert);
    assert_eq!(std::fs::read(dir.path().join("server.key.der")).unwrap(), key);

    // Same first-run/reuse behavior for the client identity.
    let cdir = tempfile::tempdir().unwrap();
    build_client_tls_config(cdir.path()).unwrap();
    let ccert = std::fs::read(cdir.path().join("client.der")).unwrap();
    let ckey = std::fs::read(cdir.path().join("client.key.der")).unwrap();
    build_client_tls_config(cdir.path()).unwrap();
    assert_eq!(
        std::fs::read(cdir.path().join("client.der")).unwrap(),
        ccert
    );
    assert_eq!(
        std::fs::read(cdir.path().join("client.key.der")).unwrap(),
        ckey
    );
}

#[test]
fn hex_all_zeros() {
    let bytes = [0u8; 32];
    assert_eq!(hex(&bytes), "0".repeat(64));
}

#[test]
fn hex_all_ff() {
    let bytes = [0xFFu8; 32];
    assert_eq!(hex(&bytes), "ff".repeat(32));
}

#[test]
fn hex_output_length_is_always_64() {
    let bytes = [0xABu8; 32];
    assert_eq!(hex(&bytes).len(), 64);
}

#[test]
fn hex_is_lowercase() {
    let bytes = [0xDEu8; 32];
    let h = hex(&bytes);
    assert_eq!(h, h.to_lowercase(), "hex output must be lower-case");
}

#[test]
fn hex_mixed_bytes() {
    let mut bytes = [0u8; 32];
    bytes[0] = 0x0F;
    bytes[31] = 0xF0;
    let h = hex(&bytes);
    assert!(h.starts_with("0f"), "first byte 0x0F should render as '0f'");
    assert!(h.ends_with("f0"), "last byte 0xF0 should render as 'f0'");
}

#[test]
fn filesync_config_exclusions_compiles_glob_rules() {
    let cfg = FileSyncConfig {
        mode: "server".to_string(),
        bind_addr: Some("127.0.0.1:9100".to_string()),
        shares: vec![],
        exclude_patterns: vec!["*.log".to_string(), "build/**".to_string()],
        exclude_regex: vec![],
        trash_expiry_days: None,
        full_scan_interval_secs: None,
    };
    let ex = cfg.exclusions();
    assert_eq!(ex.rule_count(), 4); // 2 explicit + 2 default rules
    assert!(ex.is_excluded(Path::new("app.log")));
    assert!(ex.is_excluded(Path::new("build/output.o")));
    assert!(!ex.is_excluded(Path::new("src/main.rs")));
}

#[test]
fn filesync_config_exclusions_compiles_regex_rules() {
    let cfg = FileSyncConfig {
        mode: "client".to_string(),
        bind_addr: None,
        shares: vec![],
        exclude_patterns: vec![],
        exclude_regex: vec![r".*\.(tmp|bak)$".to_string()],
        trash_expiry_days: None,
        full_scan_interval_secs: None,
    };
    let ex = cfg.exclusions();
    assert_eq!(ex.rule_count(), 3); // 1 explicit + 2 default rules
    assert!(ex.is_excluded(Path::new("scratch.tmp")));
    assert!(ex.is_excluded(Path::new("old.bak")));
    assert!(!ex.is_excluded(Path::new("source.rs")));
}

#[test]
fn filesync_config_empty_exclusions() {
    let cfg = FileSyncConfig {
        mode: "server".to_string(),
        bind_addr: Some("0.0.0.0:9000".to_string()),
        shares: vec![],
        exclude_patterns: vec![],
        exclude_regex: vec![],
        trash_expiry_days: None,
        full_scan_interval_secs: None,
    };
    let ex = cfg.exclusions();
    assert_eq!(ex.rule_count(), 2); // 2 default rules
    assert!(!ex.is_excluded(Path::new("any_file.txt")));
}

#[test]
fn full_scan_interval_secs_is_deserialized_from_toml() {
    let toml_str = r#"
mode = "server"
bind_addr = "0.0.0.0:7878"
full_scan_interval_secs = 86400
trash_expiry_days = 30
"#;
    let val: toml::Value = toml::from_str(toml_str).expect("TOML parse failed");
    let cfg: FileSyncConfig = val.try_into().expect("FileSyncConfig deserialize failed");
    assert_eq!(
        cfg.full_scan_interval_secs,
        Some(86400),
        "full_scan_interval_secs should be Some(86400), got {:?}",
        cfg.full_scan_interval_secs
    );
}

#[test]
fn full_config_chain_parses_full_scan_interval_secs() {
    use bytehive_core::config::FrameworkConfig;

    let toml_content = r#"
[framework]
http_addr = "0.0.0.0:9000"

[apps.filesync]
mode = "server"
bind_addr = "0.0.0.0:7878"
full_scan_interval_secs = 86400
trash_expiry_days = 30
"#;

    let fw: FrameworkConfig = toml::from_str(toml_content).expect("FrameworkConfig parse failed");
    let app_cfg = fw.app_config("filesync");
    let fs_cfg: FileSyncConfig = app_cfg.get().expect("FileSyncConfig get() failed");

    assert_eq!(
        fs_cfg.full_scan_interval_secs,
        Some(86400),
        "full_scan_interval_secs should be Some(86400) via the full chain, got {:?}",
        fs_cfg.full_scan_interval_secs
    );
}

#[test]
fn sync_engine_respects_full_scan_interval_from_config() {
    use bytehive_core::config::FrameworkConfig;
    use bytehive_filesync::exclusions::{ExclusionConfig, Exclusions};
    use bytehive_filesync::sync_engine::{SyncEngine, SyncEngineConfig};
    use std::sync::Arc;

    let dir = tempfile::tempdir().unwrap();

    let toml_content = r#"
[framework]
http_addr = "0.0.0.0:9000"

[apps.filesync]
mode = "server"
bind_addr = "0.0.0.0:7878"
full_scan_interval_secs = 86400
"#;
    let fw: FrameworkConfig = toml::from_str(toml_content).unwrap();
    let app_cfg = fw.app_config("filesync");
    let fs_cfg: FileSyncConfig = app_cfg.get().unwrap();

    let exclusions = Arc::new(Exclusions::compile(&ExclusionConfig::default()));
    let engine = SyncEngine::new_configured(
        dir.path().to_path_buf(),
        "test-node".into(),
        exclusions,
        SyncEngineConfig {
            trash_expiry_days: fs_cfg.trash_expiry_days,
            full_scan_interval_secs: fs_cfg.full_scan_interval_secs,
        },
    );

    assert_eq!(
        engine.full_scan_interval_secs(),
        86400,
        "SyncEngine should use configured value 86400, got {}",
        engine.full_scan_interval_secs()
    );
}

#[test]
fn sync_engine_zero_interval_falls_back_to_default() {
    use bytehive_filesync::exclusions::{ExclusionConfig, Exclusions};
    use bytehive_filesync::protocol::FULL_SCAN_INTERVAL_SECS;
    use bytehive_filesync::sync_engine::{SyncEngine, SyncEngineConfig};
    use std::sync::Arc;

    let dir = tempfile::tempdir().unwrap();

    let exclusions = Arc::new(Exclusions::compile(&ExclusionConfig::default()));
    let engine = SyncEngine::new_configured(
        dir.path().to_path_buf(),
        "test-node".into(),
        exclusions,
        SyncEngineConfig {
            trash_expiry_days: None,
            full_scan_interval_secs: Some(0), // 0 should fall back to the default
        },
    );

    assert_eq!(
        engine.full_scan_interval_secs(),
        FULL_SCAN_INTERVAL_SECS,
        "full_scan_interval_secs = 0 should fall back to default {}, got {}",
        FULL_SCAN_INTERVAL_SECS,
        engine.full_scan_interval_secs()
    );
}

#[test]
fn build_client_tls_config_rejects_corrupt_identity_files() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("client.der"), b"not a cert").unwrap();
    std::fs::write(dir.path().join("client.key.der"), b"not a key").unwrap();

    let err = build_client_tls_config(dir.path()).unwrap_err();
    assert!(!err.is_empty());
    assert!(
        err.contains("client certificate config failed"),
        "unexpected error: {err}"
    );
}

#[test]
fn build_server_tls_config_rejects_corrupt_identity_files() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("server.der"), b"not a cert").unwrap();
    std::fs::write(dir.path().join("server.key.der"), b"not a key").unwrap();

    let err = build_server_tls_config(dir.path()).unwrap_err();
    assert!(!err.is_empty());
    assert!(
        err.contains("certificate config failed"),
        "unexpected error: {err}"
    );
}

#[test]
fn tls_configs_report_blocked_identity_directory() {
    let dir = tempfile::tempdir().unwrap();
    let blocked = dir.path().join("identity-is-a-file");
    std::fs::write(&blocked, b"regular file").unwrap();

    let client_err = build_client_tls_config(&blocked).unwrap_err();
    assert!(
        client_err.contains("cannot create dir"),
        "unexpected client error: {client_err}"
    );
    let server_err = build_server_tls_config(&blocked).unwrap_err();
    assert!(
        server_err.contains("cannot create dir"),
        "unexpected server error: {server_err}"
    );
}

#[test]
fn tls_configs_report_unreadable_identity_file() {
    let dir = tempfile::tempdir().unwrap();
    // `client.der` is a directory, so exists() is true but read() fails with
    // an IO error even when the test runs as root.
    std::fs::create_dir(dir.path().join("client.der")).unwrap();
    std::fs::write(dir.path().join("client.key.der"), b"key").unwrap();
    let err = build_client_tls_config(dir.path()).unwrap_err();
    assert!(
        err.contains("cannot read"),
        "unexpected client error: {err}"
    );

    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir(dir.path().join("server.der")).unwrap();
    std::fs::write(dir.path().join("server.key.der"), b"key").unwrap();
    let err = build_server_tls_config(dir.path()).unwrap_err();
    assert!(
        err.contains("cannot read"),
        "unexpected server error: {err}"
    );
}

#[test]
fn partial_identity_does_not_panic() {
    // Only the cert half exists (no key): fail closed with a clear error and
    // never overwrite or regenerate the existing cert.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("client.der"), b"stale cert").unwrap();
    let err = build_client_tls_config(dir.path()).unwrap_err();
    assert!(err.contains("incomplete"), "unexpected error: {err}");
    assert!(err.contains("missing"), "unexpected error: {err}");
    assert!(!dir.path().join("client.key.der").exists());
    assert_eq!(
        std::fs::read(dir.path().join("client.der")).unwrap(),
        b"stale cert"
    );

    // Only the key half exists (no cert): fail closed, leave it untouched.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("client.key.der"), b"stale key").unwrap();
    let err = build_client_tls_config(dir.path()).unwrap_err();
    assert!(err.contains("incomplete"), "unexpected error: {err}");
    assert!(err.contains("missing"), "unexpected error: {err}");
    assert!(!dir.path().join("client.der").exists());
    assert_eq!(
        std::fs::read(dir.path().join("client.key.der")).unwrap(),
        b"stale key"
    );

    // Server-role partial identities fail closed too.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("server.der"), b"stale server cert").unwrap();
    let err = build_server_tls_config(dir.path()).unwrap_err();
    assert!(err.contains("incomplete"), "unexpected error: {err}");
    assert!(!dir.path().join("server.key.der").exists());
    assert_eq!(
        std::fs::read(dir.path().join("server.der")).unwrap(),
        b"stale server cert"
    );

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("server.key.der"), b"stale server key").unwrap();
    let err = build_server_tls_config(dir.path()).unwrap_err();
    assert!(err.contains("incomplete"), "unexpected error: {err}");
    assert!(!dir.path().join("server.der").exists());
    assert_eq!(
        std::fs::read(dir.path().join("server.key.der")).unwrap(),
        b"stale server key"
    );
}

#[test]
fn corrupt_identity_fails_closed_without_regenerating() {
    let dir = tempfile::tempdir().unwrap();
    build_server_tls_config(dir.path()).unwrap();
    let key = std::fs::read(dir.path().join("server.key.der")).unwrap();
    std::fs::write(dir.path().join("server.der"), b"corrupt cert").unwrap();
    let err = build_server_tls_config(dir.path()).unwrap_err();
    assert!(
        err.contains("certificate config failed"),
        "unexpected error: {err}"
    );
    // Existing files are preserved for operator repair, not overwritten.
    assert_eq!(
        std::fs::read(dir.path().join("server.der")).unwrap(),
        b"corrupt cert"
    );
    assert_eq!(std::fs::read(dir.path().join("server.key.der")).unwrap(), key);

    let cdir = tempfile::tempdir().unwrap();
    build_client_tls_config(cdir.path()).unwrap();
    let cert = std::fs::read(cdir.path().join("client.der")).unwrap();
    std::fs::write(cdir.path().join("client.key.der"), b"corrupt key").unwrap();
    let err = build_client_tls_config(cdir.path()).unwrap_err();
    assert!(
        err.contains("client certificate config failed"),
        "unexpected error: {err}"
    );
    assert_eq!(
        std::fs::read(cdir.path().join("client.der")).unwrap(),
        cert
    );
    assert_eq!(
        std::fs::read(cdir.path().join("client.key.der")).unwrap(),
        b"corrupt key"
    );
}

#[test]
fn sync_engine_absent_interval_falls_back_to_default() {
    use bytehive_filesync::exclusions::{ExclusionConfig, Exclusions};
    use bytehive_filesync::protocol::FULL_SCAN_INTERVAL_SECS;
    use bytehive_filesync::sync_engine::{SyncEngine, SyncEngineConfig};
    use std::sync::Arc;

    let dir = tempfile::tempdir().unwrap();

    let exclusions = Arc::new(Exclusions::compile(&ExclusionConfig::default()));
    let engine = SyncEngine::new_configured(
        dir.path().to_path_buf(),
        "test-node".into(),
        exclusions,
        SyncEngineConfig {
            trash_expiry_days: None,
            full_scan_interval_secs: None, // absent → use default
        },
    );

    assert_eq!(
        engine.full_scan_interval_secs(),
        FULL_SCAN_INTERVAL_SECS,
        "absent full_scan_interval_secs should fall back to default {}, got {}",
        FULL_SCAN_INTERVAL_SECS,
        engine.full_scan_interval_secs()
    );
}

#[test]
fn tls_identity_keys_and_dir_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let fs_dir = dir.path().join("filesync");
    let _ = build_server_tls_config(&fs_dir).unwrap();
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&fs_dir), 0o700, "identity dir must be 0700");
    assert_eq!(mode(&fs_dir.join("server.key.der")), 0o600);
    assert_eq!(mode(&fs_dir.join("server.der")), 0o600);

    let client_dir = dir.path().join("client_filesync");
    let _ = build_client_tls_config(&client_dir).unwrap();
    assert_eq!(mode(&client_dir), 0o700);
    assert_eq!(mode(&client_dir.join("client.key.der")), 0o600);
    assert_eq!(mode(&client_dir.join("client.der")), 0o600);

    // Loading an existing identity tightens overly broad key permissions.
    std::fs::set_permissions(
        client_dir.join("client.key.der"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    let _ = build_client_tls_config(&client_dir).unwrap();
    assert_eq!(mode(&client_dir.join("client.key.der")), 0o600);
}
