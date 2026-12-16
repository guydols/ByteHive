use bytehive_core::auth::Auth;
use bytehive_core::config::FrameworkConfig;
use bytehive_core::config_store::ConfigStore;
use bytehive_core::logging;
use bytehive_core::{ApiServer, AppRegistry, MessageBus, ShareStore, UserStore};
use bytehive_filebrowser::FileBrowserApp;
use bytehive_notes::NotesApp;

use clap::Parser;
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Parser, Debug)]
#[command(name = "bytehive", about = "ByteHive personal cloud framework")]
struct Cli {
    #[arg(short, long, default_value = "config.toml")]
    config: PathBuf,
}

/// How the config file was obtained. Only `Loaded`/`Absent` can reach the
/// running server: corrupt/invalid configs fail closed at startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfigState {
    Loaded,
    Absent,
}

/// Load the config. A missing file yields defaults (first-run setup can create
/// it, marked `Absent`); an unreadable, corrupt or invalid file is an error and
/// the server refuses to start (fail-closed; nothing is rewritten).
fn load_config(path: &Path) -> Result<(FrameworkConfig, ConfigState, Option<String>), String> {
    match std::fs::metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((
            FrameworkConfig::default(),
            ConfigState::Absent,
            Some(format!(
                "config file {} not found — starting with built-in defaults",
                path.display()
            )),
        )),
        _ => match ConfigStore::new(path).load() {
            Ok(c) => Ok((c, ConfigState::Loaded, None)),
            Err(e) => Err(format!(
                "config file {} is invalid ({e}) — refusing to start",
                path.display()
            )),
        },
    }
}

fn main() {
    let cli = Cli::parse();

    let (cfg, config_state, config_notice) = match load_config(&cli.config) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };
    let cfg = Arc::new(cfg);

    // Raw text kept so UserStore can splice auth sections back on every
    // mutation without disturbing comments/formatting elsewhere.
    let raw_toml = ConfigStore::new(&cli.config)
        .read_raw()
        .unwrap_or_default();

    std::env::set_var("RUST_LOG", &cfg.framework.log_level);
    let stderr_logger = env_logger::Builder::from_default_env().build();
    let log_root = logging::resolve_log_dir(&cfg.logging);
    if let Err(e) = logging::init(stderr_logger, &log_root, &cfg.logging) {
        eprintln!("warning: logger already installed: {e}");
    }

    log::info!("ByteHive starting up");
    log::info!(
        "logs: {} (server) and {} (bus)",
        logging::server_log_path(&log_root).display(),
        logging::bus_log_path(&log_root).display()
    );
    if let Some(notice) = config_notice {
        log::warn!("{notice}");
    }

    let bus = MessageBus::new();

    match logging::spawn_bus_logger(&bus, &log_root, &cfg.logging) {
        Ok(_) => log::debug!("bus logger started"),
        Err(e) => log::warn!("bus logger not started: {e}"),
    }
    if let Err(e) = logging::spawn_cleanup(log_root, &cfg.logging) {
        log::warn!("log cleanup not started: {e}");
    }

    // First-run (`Absent`) and loaded configs may be persisted via ConfigStore.
    let persist_path = match config_state {
        ConfigState::Loaded | ConfigState::Absent => Some(cli.config.clone()),
    };

    let user_store = UserStore::new(
        cfg.users.clone(),
        cfg.groups.clone(),
        cfg.api_keys.clone(),
        cfg.framework.http_token.clone(),
        persist_path,
        raw_toml,
    );

    let auth = Arc::new(Auth::new(cfg.framework.http_token.clone()));

    // ShareStore is constructed once here from FrameworkConfig and shared with
    // core HTTP, filebrowser, filesync and notes via AppContext.shares.
    let shares = ShareStore::from_config(&cfg, Some(cli.config.clone()));

    let registry = AppRegistry::new(
        Arc::clone(&bus),
        Arc::clone(&cfg),
        Arc::clone(&user_store),
        cli.config.clone(),
        Arc::clone(&shares),
    );

    register_filesync(&registry, &cfg);
    register_filebrowser(&registry, &cfg);
    register_notes(&registry, &cfg);

    let api = ApiServer::new(
        cfg.framework.http_addr.clone(),
        Arc::clone(&registry),
        Arc::clone(&bus),
        auth,
        Arc::clone(&user_store),
        Arc::clone(&shares),
        cfg.framework.web_root.clone(),
    );

    match api.start() {
        Ok(_) => log::info!("Dashboard → http://{}/", cfg.framework.http_addr),
        Err(e) => {
            log::error!("Failed to start HTTP API: {e}");
            std::process::exit(1);
        }
    }

    log::info!("ByteHive running. Press Ctrl+C to stop.");
    loop {
        std::thread::sleep(std::time::Duration::from_secs(60));
    }
}

fn should_register_filesync(cfg: &FrameworkConfig) -> bool {
    cfg.apps.contains_key("filesync")
}

fn should_register_filebrowser(cfg: &FrameworkConfig) -> bool {
    // Filebrowser registers on its own section, and stays registered for
    // legacy configs that only define `[apps.filesync]` (its root fallback).
    cfg.apps.contains_key("filebrowser") || cfg.apps.contains_key("filesync")
}

fn register_filesync(registry: &Arc<AppRegistry>, cfg: &FrameworkConfig) {
    if !should_register_filesync(cfg) {
        log::debug!("no [apps.filesync] config — skipping filesync");
        return;
    }
    match registry.register(bytehive_filesync::FileSyncApp::new()) {
        Ok(()) => log::info!("filesync registered"),
        Err(e) => log::error!("failed to register filesync: {e}"),
    }
}

fn register_filebrowser(registry: &Arc<AppRegistry>, cfg: &FrameworkConfig) {
    if !should_register_filebrowser(cfg) {
        log::debug!("no [apps.filebrowser] or [apps.filesync] config — skipping filebrowser");
        return;
    }
    match registry.register(FileBrowserApp::new(cfg)) {
        Ok(()) => log::info!("filebrowser registered"),
        Err(e) => log::error!("failed to register filebrowser: {e}"),
    }
}

fn should_register_notes(cfg: &FrameworkConfig) -> bool {
    // Notes has its own config section and reads AppContext.shares; it does
    // not depend on [apps.filesync] or [apps.filebrowser].
    cfg.apps.contains_key("notes")
}

fn register_notes(registry: &Arc<AppRegistry>, cfg: &FrameworkConfig) {
    if !should_register_notes(cfg) {
        log::debug!("no [apps.notes] config — skipping notes");
        return;
    }
    match registry.register(NotesApp::new()) {
        Ok(()) => log::info!("notes registered"),
        Err(e) => log::error!("failed to register notes: {e}"),
    }
}

#[cfg(test)]
mod tests {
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
        let dir =
            std::env::temp_dir().join(format!("bytehive-main-test-{}-{seq}", std::process::id()));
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
        legacy.apps.insert(
            "filesync".into(),
            toml::Value::Table(toml::map::Map::new()),
        );
        assert!(should_register_filebrowser(&legacy));
        assert!(should_register_filesync(&legacy));
    }

    #[test]
    fn notes_registration_is_independent_of_filesync() {
        let mut cfg = FrameworkConfig::default();
        assert!(!should_register_notes(&cfg));
        cfg.apps.insert(
            "notes".into(),
            toml::Value::Table(toml::map::Map::new()),
        );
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
        cfg.apps
            .insert("notes".into(), table(&[("folder", "/absolute")]));
        let cfg = Arc::new(cfg);
        let registry = test_registry(&cfg, cfg_path);
        register_notes(&registry, &cfg);
        assert!(registry.app_info("notes").is_none());
        registry.stop_all();
    }

    #[test]
    fn register_filesync_logs_failure_for_invalid_config() {
        let (_d, cfg_path) = tmp_file("config.toml", None);
        let mut cfg = FrameworkConfig::default();
        cfg.apps.insert(
            "filesync".into(),
            toml::Value::Table(toml::map::Map::new()),
        );
        let cfg = Arc::new(cfg);
        let registry = test_registry(&cfg, cfg_path);
        register_filesync(&registry, &cfg);
        assert!(registry.app_info("filesync").is_none());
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
        assert!(registry.app_info("filebrowser").is_none());
        registry.stop_all();
        drop(d);
    }
}
