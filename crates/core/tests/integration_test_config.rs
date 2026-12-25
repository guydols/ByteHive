use bytehive_core::config::{AppConfig, FrameworkConfig, FrameworkSection};
use bytehive_core::error::CoreError;
use std::collections::HashMap;
use std::io::Write;
use tempfile::NamedTempFile;

#[test]
fn framework_config_load_valid_toml() {
    let content = r#"
        [framework]
        http_addr = "127.0.0.1:8080"
        log_level = "debug"

        [apps.myapp]
        key = "value"
    "#;
    let mut file = NamedTempFile::new().unwrap();
    file.write_all(content.as_bytes()).unwrap();
    let config = FrameworkConfig::load(file.path()).unwrap();
    assert_eq!(config.framework.http_addr, "127.0.0.1:8080");
    assert_eq!(config.framework.log_level, "debug");
    assert!(config.apps.contains_key("myapp"));
    let app_config = config.app_config("myapp");
    let val: toml::Value = app_config.get().unwrap();
    assert_eq!(val["key"].as_str(), Some("value"));
}

#[test]
fn legacy_web_root_and_http_token_fields_are_ignored() {
    let content = r#"
        [framework]
        http_addr = "127.0.0.1:8080"
        http_token = "test"
        web_root = "/srv/old-web"
        log_level = "debug"
    "#;
    let cfg = FrameworkConfig::from_toml(content)
        .expect("legacy web_root/http_token keys must be ignored");
    assert_eq!(cfg.framework.http_addr, "127.0.0.1:8080");
    assert_eq!(cfg.framework.log_level, "debug");
}

#[test]
fn framework_config_load_missing_file_returns_error() {
    let path = std::path::PathBuf::from("/nonexistent/file.toml");
    let err = FrameworkConfig::load(&path).unwrap_err();
    assert!(matches!(err, CoreError::Config(_)));
}

#[test]
fn app_config_empty_returns_default() {
    let config = FrameworkConfig {
        framework: FrameworkSection::default(),
        users: vec![],
        groups: vec![],
        api_keys: vec![],
        apps: HashMap::new(),
        logging: Default::default(),
        spaces: Default::default(),
        shares: vec![],
        grants: vec![],
    };
    let app_cfg = config.app_config("nonexistent");
    assert_eq!(app_cfg.raw().as_table().unwrap().len(), 0);
}

#[test]
fn app_config_empty_produces_empty_table() {
    let cfg = AppConfig::empty();
    assert!(cfg.raw().as_table().unwrap().is_empty());
}

#[test]
fn framework_config_load_invalid_toml_returns_error() {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    std::io::Write::write_all(&mut file, b"not valid [[[toml").unwrap();
    let err = FrameworkConfig::load(file.path()).unwrap_err();
    assert!(matches!(err, CoreError::Config(_)));
}

#[test]
fn load_raw_returns_file_contents() {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    std::io::Write::write_all(&mut file, b"[framework]\n").unwrap();
    let raw = FrameworkConfig::load_raw(file.path());
    assert_eq!(raw, "[framework]\n");
}

#[test]
fn load_raw_returns_empty_string_for_missing_file() {
    let raw = FrameworkConfig::load_raw(std::path::Path::new("/nonexistent/missing.toml"));
    assert!(raw.is_empty());
}

#[test]
fn framework_defaults_applied_when_fields_omitted() {
    let content = "[framework]\n";
    let mut file = NamedTempFile::new().unwrap();
    file.write_all(content.as_bytes()).unwrap();
    let config = FrameworkConfig::load(file.path()).unwrap();
    assert_eq!(config.framework.http_addr, "0.0.0.0:9000");
    assert_eq!(config.framework.log_level, "info");
}

#[test]
fn app_config_get_returns_error_on_type_mismatch() {
    use serde::Deserialize;
    #[derive(Deserialize)]
    struct Typed {
        #[allow(dead_code)]
        port: u16,
    }
    let cfg = AppConfig::empty();
    let result: Result<Typed, _> = cfg.get();
    assert!(result.is_err());
}

#[test]
fn shares_grants_and_spaces_parse_with_defaults() {
    let content = r#"
        [spaces]
        base_dirs = ["/srv/data", "/mnt/cloud"]

        [[shares]]
        id = "s1"
        name = "Docs"
        path = "/srv/data/docs"
        owner = "admin"

        [[grants]]
        share_id = "s1"
        principal_type = "user"
        principal = "alice"
        role = "editor"
        prefix = "team/"
    "#;
    let cfg: FrameworkConfig = toml::from_str(content).unwrap();
    assert_eq!(cfg.spaces.base_dirs, vec!["/srv/data", "/mnt/cloud"]);
    assert_eq!(
        cfg.shares,
        vec![bytehive_core::ShareDef {
            id: "s1".into(),
            name: "Docs".into(),
            path: "/srv/data/docs".into(),
            owner: "admin".into(),
        }]
    );
    assert_eq!(cfg.grants.len(), 1);
    let g = &cfg.grants[0];
    assert_eq!(g.share_id, "s1");
    assert_eq!(g.principal_type, "user");
    assert_eq!(g.principal, "alice");
    assert_eq!(g.role, "editor");
    assert_eq!(g.prefix, "team/");
    assert_eq!(g.normalized_prefix(), "team");
}

#[test]
fn omitted_shares_grants_spaces_are_empty() {
    let cfg: FrameworkConfig = toml::from_str("[framework]\n").unwrap();
    assert!(cfg.shares.is_empty());
    assert!(cfg.grants.is_empty());
    assert!(cfg.spaces.base_dirs.is_empty());
    let g = bytehive_core::GrantDef {
        share_id: "s".into(),
        principal_type: "user".into(),
        principal: "bob".into(),
        role: "viewer".into(),
        prefix: String::new(),
    };
    assert_eq!(g.prefix, "");
    assert_eq!(g.normalized_prefix(), "");
}

#[test]
fn spaces_accepts_shares_settings_alias() {
    let cfg: FrameworkConfig =
        toml::from_str("[shares_settings]\nbase_dirs = [\"/srv\"]\n").unwrap();
    assert_eq!(cfg.spaces.base_dirs, vec!["/srv"]);
}

#[test]
fn api_keys_as_user_is_trimmed_and_must_be_non_empty() {
    let cfg = FrameworkConfig::from_toml(
        "[[api_keys]]\nname = \"k\"\nkey = \"secret\"\nas_user = \"  alice  \"\n",
    )
    .unwrap();
    assert_eq!(cfg.api_keys[0].as_user, "alice");

    let empty = FrameworkConfig::from_toml(
        "[[api_keys]]\nname = \"k\"\nkey = \"secret\"\nas_user = \"\"\n",
    )
    .unwrap_err();
    assert!(matches!(empty, CoreError::Config(_)));
    assert!(empty.to_string().contains("as_user"));

    let spaces = FrameworkConfig::from_toml(
        "[[api_keys]]\nname = \"k\"\nkey = \"secret\"\nas_user = \"   \"\n",
    )
    .unwrap_err();
    assert!(matches!(spaces, CoreError::Config(_)));
}
