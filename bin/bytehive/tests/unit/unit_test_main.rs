use super::*;

/// Unique scratch dir under the OS temp dir (removed on drop).
struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn tmp_file(name: &str, body: Option<&str>) -> (Scratch, PathBuf) {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("bytehive-main-test-{}-{seq}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(name);
    if let Some(body) = body {
        std::fs::write(&path, body).unwrap();
    }
    (Scratch(dir), path)
}

#[test]
fn missing_config_starts_with_defaults() {
    let (_d, path) = tmp_file("config.toml", None);
    let (cfg, state, notice) = load_config(&path).unwrap();
    assert_eq!(state, ConfigState::Absent);
    assert!(notice.unwrap().contains("not found"));
    assert_eq!(cfg.framework.log_level, "info");
    assert_eq!(cfg.logging, bytehive_core::config::LoggingConfig::default());
}

#[test]
fn corrupt_config_fails_closed() {
    let (_d, path) = tmp_file("config.toml", Some("[framework\nnot toml"));
    let err = load_config(&path).unwrap_err();
    assert!(err.contains("invalid"), "err: {err}");
    assert!(err.contains("refusing to start"), "err: {err}");
}

#[test]
fn config_with_empty_api_key_as_user_fails_closed() {
    let (_d, path) = tmp_file(
        "config.toml",
        Some("[[api_keys]]\nname = \"k\"\nkey = \"x\"\nas_user = \"  \"\n"),
    );
    let err = load_config(&path).unwrap_err();
    assert!(err.contains("as_user"), "err: {err}");
}

#[test]
fn valid_config_is_loaded_with_logging_section() {
    let (_d, path) = tmp_file(
        "config.toml",
        Some("[framework]\nhttp_addr = \"127.0.0.1:9100\"\n[logging]\nmax_files = 3\n"),
    );
    let (cfg, state, notice) = load_config(&path).unwrap();
    assert_eq!(state, ConfigState::Loaded);
    assert!(notice.is_none());
    assert_eq!(cfg.framework.http_addr, "127.0.0.1:9100");
    assert_eq!(cfg.logging.max_files, 3);
}

#[test]
fn repo_config_toml_still_parses() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config.toml");
    let (_cfg, state, _) = load_config(&path).unwrap();
    assert_eq!(state, ConfigState::Loaded);
}

#[test]
fn filebrowser_registration_is_independent_of_filesync() {
    let mut cfg = FrameworkConfig::default();
    assert!(!should_register_filebrowser(&cfg));
    assert!(!should_register_filesync(&cfg));

    cfg.apps.insert(
        "filebrowser".into(),
        toml::Value::Table(toml::map::Map::new()),
    );
    assert!(should_register_filebrowser(&cfg));
    assert!(!should_register_filesync(&cfg));

    let mut legacy = FrameworkConfig::default();
    legacy
        .apps
        .insert("filesync".into(), toml::Value::Table(toml::map::Map::new()));
    assert!(should_register_filebrowser(&legacy));
    assert!(should_register_filesync(&legacy));
}

#[test]
fn notes_registration_is_independent_of_filesync() {
    let mut cfg = FrameworkConfig::default();
    assert!(!should_register_notes(&cfg));
    cfg.apps
        .insert("notes".into(), toml::Value::Table(toml::map::Map::new()));
    assert!(should_register_notes(&cfg));
    assert!(!should_register_filesync(&cfg));
    assert!(!should_register_filebrowser(&cfg));

    let cfg = Arc::new(cfg);
    let shares = ShareStore::from_config(&cfg, None);
    let registry = AppRegistry::new(
        MessageBus::new(),
        Arc::clone(&cfg),
        UserStore::empty(),
        PathBuf::from("config.toml"),
        shares,
    );
    register_notes(&registry, &cfg);
    let info = registry.app_info("notes").expect("notes registered");
    assert_eq!(info.status, bytehive_core::AppStatus::Running);
    registry.stop_all();
}

#[test]
fn filebrowser_loads_without_filesync_section() {
    let (_d, cfg_path) = tmp_file("config.toml", None);
    let root = cfg_path.parent().unwrap().join("fb-root");
    std::fs::create_dir_all(&root).unwrap();
    let cfg: FrameworkConfig = toml::from_str(&format!(
        "[apps.filebrowser]\nroot = {:?}\n",
        root.display().to_string()
    ))
    .unwrap();
    assert!(!cfg.apps.contains_key("filesync"));
    let cfg = Arc::new(cfg);
    let shares = ShareStore::from_config(&cfg, Some(cfg_path.clone()));
    let registry = AppRegistry::new(
        MessageBus::new(),
        Arc::clone(&cfg),
        UserStore::empty(),
        cfg_path.clone(),
        shares,
    );
    register_filebrowser(&registry, &cfg);
    let info = registry.app_info("filebrowser");
    assert!(info.is_some(), "filebrowser registered without filesync");
    assert_eq!(
        info.unwrap().status,
        bytehive_core::AppStatus::Running,
        "filebrowser should start with its own config root"
    );
    registry.stop_all();
}

fn test_registry(cfg: &Arc<FrameworkConfig>, config_path: PathBuf) -> Arc<AppRegistry> {
    let shares = ShareStore::from_config(cfg, Some(config_path.clone()));
    AppRegistry::new(
        MessageBus::new(),
        Arc::clone(cfg),
        UserStore::empty(),
        config_path,
        shares,
    )
}

fn table(entries: &[(&str, &str)]) -> toml::Value {
    let mut m = toml::map::Map::new();
    for (k, v) in entries {
        m.insert((*k).into(), toml::Value::String((*v).into()));
    }
    toml::Value::Table(m)
}

#[test]
fn registration_helpers_skip_absent_sections() {
    let (_d, cfg_path) = tmp_file("config.toml", None);
    let cfg = Arc::new(FrameworkConfig::default());
    let registry = test_registry(&cfg, cfg_path);
    register_filesync(&registry, &cfg);
    register_filebrowser(&registry, &cfg);
    register_notes(&registry, &cfg);
    assert!(registry.app_info("filesync").is_none());
    assert!(registry.app_info("filebrowser").is_none());
    assert!(registry.app_info("notes").is_none());
    registry.stop_all();
}

#[test]
fn register_notes_logs_failure_for_invalid_folder() {
    let (_d, cfg_path) = tmp_file("config.toml", None);
    let mut cfg = FrameworkConfig::default();
    cfg.apps.insert(
        "notes".into(),
        table(&[("folder", "/absolute"), ("share_id", "s1")]),
    );
    let cfg = Arc::new(cfg);
    let registry = test_registry(&cfg, cfg_path);
    register_notes(&registry, &cfg);
    let info = registry.app_info("notes").expect("failed app retained");
    assert_eq!(info.status, bytehive_core::AppStatus::Failed);
    assert!(
        info.status_detail
            .as_deref()
            .map(|d| !d.is_empty())
            .unwrap_or(false),
        "failed registration should keep a detail message"
    );
    registry.stop_all();
}

#[test]
fn register_filesync_logs_failure_for_invalid_config() {
    let (_d, cfg_path) = tmp_file("config.toml", None);
    let mut cfg = FrameworkConfig::default();
    cfg.apps
        .insert("filesync".into(), toml::Value::Table(toml::map::Map::new()));
    let cfg = Arc::new(cfg);
    let registry = test_registry(&cfg, cfg_path);
    register_filesync(&registry, &cfg);
    let info = registry.app_info("filesync").expect("failed app retained");
    assert_eq!(info.status, bytehive_core::AppStatus::Failed);
    assert!(
        info.status_detail
            .as_deref()
            .map(|d| !d.is_empty())
            .unwrap_or(false),
        "failed registration should keep a detail message"
    );
    registry.stop_all();
}

#[test]
fn register_filesync_success_server_mode() {
    let (d, cfg_path) = tmp_file("config.toml", None);
    let mut cfg = FrameworkConfig::default();
    cfg.apps.insert(
        "filesync".into(),
        table(&[("mode", "server"), ("bind_addr", "127.0.0.1:0")]),
    );
    let cfg = Arc::new(cfg);
    let registry = test_registry(&cfg, cfg_path);
    register_filesync(&registry, &cfg);
    let info = registry.app_info("filesync").expect("filesync registered");
    assert_eq!(info.status, bytehive_core::AppStatus::Running);
    registry.stop_all();
    drop(d);
}

#[test]
fn register_filebrowser_logs_failure_for_unusable_root() {
    let (d, cfg_path) = tmp_file("config.toml", None);
    let blocker = cfg_path.parent().unwrap().join("blocker");
    std::fs::write(&blocker, b"not a dir").unwrap();
    let root = blocker.join("sub");
    let mut cfg = FrameworkConfig::default();
    cfg.apps.insert(
        "filebrowser".into(),
        table(&[("root", root.to_str().unwrap())]),
    );
    let cfg = Arc::new(cfg);
    let registry = test_registry(&cfg, cfg_path);
    register_filebrowser(&registry, &cfg);
    let info = registry
        .app_info("filebrowser")
        .expect("failed app retained");
    assert_eq!(info.status, bytehive_core::AppStatus::Failed);
    assert!(
        info.status_detail
            .as_deref()
            .map(|d| !d.is_empty())
            .unwrap_or(false),
        "failed registration should keep a detail message"
    );
    registry.stop_all();
    drop(d);
}

#[test]
fn builtin_catalog_lists_unconfigured_apps_without_registering() {
    let (_d, cfg_path) = tmp_file("config.toml", None);
    let cfg = Arc::new(FrameworkConfig::default());
    let registry = test_registry(&cfg, cfg_path);
    define_builtin_apps(&registry);

    // Missing/empty config: catalog is populated but nothing is registered
    // or started.
    assert!(registry.all_app_infos().is_empty());
    for name in ["filesync", "filebrowser", "notes"] {
        assert!(
            registry.app_info(name).is_none(),
            "{name} must not be registered without config"
        );
    }

    let infos = registry.available_app_infos();
    let names: Vec<&str> = infos.iter().map(|i| i.name).collect();
    assert_eq!(names, ["filesync", "filebrowser", "notes"]);
    for info in &infos {
        assert_eq!(info.status, bytehive_core::AppStatus::NotConfigured);
        assert_eq!(
            serde_json::to_value(&info.status).unwrap(),
            serde_json::json!("not_configured"),
            "catalog status should serialize as not_configured"
        );
    }
    assert_eq!(
        registry
            .available_app_info("notes")
            .expect("catalog info")
            .status,
        bytehive_core::AppStatus::NotConfigured
    );
    assert!(registry.available_app_info("ghost").is_none());

    // Existing startup registration gating is unchanged: missing sections
    // still skip registration/startup.
    register_filesync(&registry, &cfg);
    register_filebrowser(&registry, &cfg);
    register_notes(&registry, &cfg);
    assert!(registry.all_app_infos().is_empty());
    registry.stop_all();
}
