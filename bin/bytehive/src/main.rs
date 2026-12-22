use bytehive_core::auth::Auth;
use bytehive_core::config::FrameworkConfig;
use bytehive_core::config_store::ConfigStore;
use bytehive_core::logging;
use bytehive_core::{ApiServer, App, AppFactory, AppRegistry, MessageBus, ShareStore, UserStore};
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

    define_builtin_apps(&registry);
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

    // Bind synchronously so an occupied/invalid address fails closed instead
    // of panicking on the background HTTP thread while main keeps running.
    let listener = match std::net::TcpListener::bind(cfg.framework.http_addr.as_str()) {
        Ok(listener) => listener,
        Err(e) => {
            log::error!(
                "Failed to bind HTTP API on {}: {e}",
                cfg.framework.http_addr
            );
            std::process::exit(1);
        }
    };
    match api.start_with_listener(listener) {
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

/// Register the built-in app catalog (without starting/registering any app).
/// Startup registration stays gated on config sections below.
fn define_builtin_apps(registry: &Arc<AppRegistry>) {
    let filesync: AppFactory =
        Arc::new(|_fw: &FrameworkConfig| -> Arc<dyn App> { bytehive_filesync::FileSyncApp::new() });
    registry.define_app(filesync);

    let filebrowser: AppFactory =
        Arc::new(|fw: &FrameworkConfig| -> Arc<dyn App> { FileBrowserApp::new(fw) });
    registry.define_app(filebrowser);

    let notes: AppFactory = Arc::new(|_fw: &FrameworkConfig| -> Arc<dyn App> { NotesApp::new() });
    registry.define_app(notes);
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
#[path = "../tests/unit/unit_test_main.rs"]
mod tests;
