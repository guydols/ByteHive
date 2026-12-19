use super::*;

#[test]
fn config_without_logging_section_uses_defaults() {
    let cfg: FrameworkConfig =
        toml::from_str("[framework]\nhttp_addr = \"127.0.0.1:1\"\n").unwrap();
    assert_eq!(cfg.logging, LoggingConfig::default());
    assert_eq!(cfg.logging.max_file_mb, 10);
    assert_eq!(cfg.logging.max_files, 5);
    assert_eq!(cfg.logging.retention_days, 14);
    assert_eq!(cfg.logging.max_total_mb, 500);
    assert_eq!(cfg.logging.cleanup_interval_secs, 3600);
    assert_eq!(cfg.logging.dir, None);
}

#[test]
fn partial_logging_section_overrides_only_given_fields() {
    let cfg: FrameworkConfig =
        toml::from_str("[framework]\n[logging]\nmax_files = 2\ndir = \"/tmp/x\"\n").unwrap();
    assert_eq!(cfg.logging.max_files, 2);
    assert_eq!(cfg.logging.dir.as_deref(), Some("/tmp/x"));
    assert_eq!(cfg.logging.max_file_mb, 10);
    assert_eq!(cfg.logging.retention_days, 14);
}

#[test]
fn config_without_framework_section_is_valid() {
    let cfg: FrameworkConfig = toml::from_str("").unwrap();
    assert_eq!(cfg.framework.http_addr, "0.0.0.0:9000");
    assert_eq!(cfg.framework.log_level, "info");
}

#[test]
fn framework_default_matches_serde_defaults() {
    let from_serde: FrameworkSection = toml::from_str("").unwrap();
    let d = FrameworkSection::default();
    assert_eq!(d.http_addr, from_serde.http_addr);
    assert_eq!(d.log_level, from_serde.log_level);
    assert_eq!(d.http_token, from_serde.http_token);
    assert_eq!(d.web_root, from_serde.web_root);
}
