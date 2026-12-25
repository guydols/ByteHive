use crate::app::{App, AppContext, AppManifest};
use crate::bus::MessageBus;
use crate::config::{AppConfig, FrameworkConfig, FrameworkSection};
use crate::config_store::ConfigStore;
use crate::error::CoreError;
use crate::http::{HttpRequest, HttpResponse};
use crate::shares::ShareStore;
use crate::users::UserStore;
use crossbeam_channel::bounded;
use parking_lot::RwLock;
use serde::Serialize;
use std::sync::Arc;
use std::time::Instant;

pub type AppFactory = Arc<dyn Fn(&FrameworkConfig) -> Arc<dyn App> + Send + Sync>;

pub struct CatalogEntry {
    pub manifest: AppManifest,
    pub factory: AppFactory,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AppStatus {
    Running,
    Stopped,
    Failed,
    NotConfigured,
}

#[derive(Debug, Clone, Serialize)]
pub struct AppInfo {
    pub name: &'static str,
    pub version: &'static str,
    pub description: &'static str,

    pub http_prefix: Option<&'static str>,

    pub ui_prefix: Option<&'static str>,

    pub nav_label: &'static str,

    pub nav_icon: &'static str,

    pub show_in_nav: bool,
    pub subscriptions: Vec<&'static str>,
    pub publishes: Vec<&'static str>,
    pub status: AppStatus,

    pub status_detail: Option<String>,

    pub config_toml: String,

    /// Structured form of `config_toml` for the dashboard's visual setting
    /// controls. Falls back to an empty object if serialization fails.
    pub config_json: serde_json::Value,

    pub uptime_secs: Option<u64>,
}

struct Slot {
    app: Arc<dyn App>,
    manifest: AppManifest,

    stop_tx: crossbeam_channel::Sender<()>,

    config: AppConfig,
    status: AppStatus,
    status_detail: Option<String>,
    started_at: Option<Instant>,
}

impl Slot {
    fn to_info(&self) -> AppInfo {
        build_app_info(
            &self.manifest,
            self.config.raw(),
            self.status.clone(),
            self.status_detail.clone(),
            self.started_at.map(|t| t.elapsed().as_secs()),
        )
    }
}

fn build_app_info(
    manifest: &AppManifest,
    config: &toml::Value,
    status: AppStatus,
    status_detail: Option<String>,
    uptime_secs: Option<u64>,
) -> AppInfo {
    let nav_label = if manifest.nav_label.is_empty() {
        manifest.name
    } else {
        manifest.nav_label
    };
    AppInfo {
        name: manifest.name,
        version: manifest.version,
        description: manifest.description,
        http_prefix: manifest.http_prefix,
        ui_prefix: manifest.ui_prefix,
        nav_label,
        nav_icon: manifest.nav_icon,
        show_in_nav: manifest.show_in_nav,
        subscriptions: manifest.subscriptions.to_vec(),
        publishes: manifest.publishes.to_vec(),
        status,
        status_detail,
        config_toml: toml::to_string_pretty(config).unwrap_or_default(),
        config_json: serde_json::to_value(config).unwrap_or_else(|_| serde_json::json!({})),
        uptime_secs,
    }
}

fn catalog_app_info(manifest: &AppManifest, fw: &FrameworkConfig) -> AppInfo {
    let configured = fw.apps.contains_key(manifest.name);
    let (status, status_detail) = if configured {
        (AppStatus::Stopped, Some("Not started".to_string()))
    } else {
        (AppStatus::NotConfigured, Some("Not configured".to_string()))
    };
    let config = fw.app_config(manifest.name);
    build_app_info(manifest, config.raw(), status, status_detail, None)
}

pub struct AppRegistry {
    slots: RwLock<Vec<Slot>>,
    catalog: RwLock<Vec<CatalogEntry>>,
    bus: Arc<MessageBus>,
    config: Arc<FrameworkConfig>,
    user_store: Arc<UserStore>,
    config_path: std::path::PathBuf,
    shares: Arc<ShareStore>,
}

impl AppRegistry {
    pub fn new(
        bus: Arc<MessageBus>,
        config: Arc<FrameworkConfig>,
        user_store: Arc<UserStore>,
        config_path: std::path::PathBuf,
        shares: Arc<ShareStore>,
    ) -> Arc<Self> {
        Arc::new(Self {
            slots: RwLock::new(Vec::new()),
            catalog: RwLock::new(Vec::new()),
            bus,
            config,
            user_store,
            config_path,
            shares,
        })
    }

    /// Register a built-in app factory in the catalog without starting or
    /// registering the app. The manifest is derived from an instance built
    /// with the startup config; the factory is later invoked with the current
    /// framework config when the app is started.
    pub fn define_app(&self, factory: AppFactory) {
        let manifest = factory(&self.config).manifest();
        let mut catalog = self.catalog.write();
        if let Some(existing) = catalog
            .iter_mut()
            .find(|e| e.manifest.name == manifest.name)
        {
            existing.manifest = manifest;
            existing.factory = factory;
        } else {
            catalog.push(CatalogEntry { manifest, factory });
        }
    }

    /// Load the latest persisted framework config, falling back to the
    /// startup config when the file is absent or unreadable.
    pub fn current_framework_config(&self) -> Arc<FrameworkConfig> {
        match ConfigStore::new(&self.config_path).load() {
            Ok(cfg) => Arc::new(cfg),
            Err(_) => Arc::clone(&self.config),
        }
    }

    /// The framework config file path used to build this registry.
    pub fn config_path(&self) -> &std::path::Path {
        &self.config_path
    }

    /// Directory containing the framework config (per-user files live under
    /// `<config_dir>/users`). If `config_path` itself is an existing directory
    /// it is used directly.
    pub fn config_dir(&self) -> std::path::PathBuf {
        if self.config_path.is_dir() {
            self.config_path.clone()
        } else {
            self.config_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| std::path::Path::new("."))
                .to_path_buf()
        }
    }

    pub fn register(&self, app: Arc<dyn App>) -> Result<(), CoreError> {
        let manifest = app.manifest();
        let name = manifest.name;

        if self.slots.read().iter().any(|s| s.manifest.name == name) {
            return Err(CoreError::AppAlreadyRegistered(name.to_string()));
        }

        let initial_config = self.current_framework_config().app_config(name);
        let (stop_tx, stop_rx) = bounded::<()>(1);

        Self::wire_subscriptions(&app, &manifest, &stop_rx, &self.bus)?;

        let ctx = AppContext {
            bus: Arc::clone(&self.bus),
            config: initial_config.clone(),
            shutdown: stop_rx,
            auth_service: Arc::clone(&self.user_store),
            config_path: self.config_path.clone(),
            shares: Arc::clone(&self.shares),
        };

        log::info!("starting app '{}' v{}", name, manifest.version);
        let result = app.start(ctx);
        let (status, detail) = match &result {
            Ok(()) => {
                log::info!("app '{}' started", name);
                (AppStatus::Running, None)
            }
            Err(e) => {
                let detail = e.to_string();
                log::error!("failed to start app '{}': {detail}", name);
                // Tear down the subscription threads wired for this attempt.
                let _ = stop_tx.send(());
                (AppStatus::Failed, Some(detail))
            }
        };
        let ok = result.is_ok();

        self.slots.write().push(Slot {
            app,
            manifest,
            stop_tx,
            config: initial_config,
            status,
            status_detail: detail,
            started_at: if ok { Some(Instant::now()) } else { None },
        });
        result
    }

    fn wire_subscriptions(
        app: &Arc<dyn App>,
        manifest: &AppManifest,
        stop_rx: &crossbeam_channel::Receiver<()>,
        bus: &Arc<MessageBus>,
    ) -> Result<(), CoreError> {
        for &pattern in manifest.subscriptions {
            let msg_rx = bus.sub(pattern);
            let app_ref = Arc::clone(app);
            let stop = stop_rx.clone();
            let tag = format!("{}-sub-{}", manifest.name, pattern);

            std::thread::Builder::new()
                .name(tag)
                .spawn(move || loop {
                    crossbeam_channel::select! {
                        recv(msg_rx) -> msg => match msg {
                            Ok(msg) => app_ref.on_message(&msg),
                            Err(_)  => break,
                        },
                        recv(stop) -> _ => break,
                    }
                })
                .map_err(CoreError::Io)?;
        }
        Ok(())
    }

    pub fn stop_app(&self, name: &str) -> Result<(), CoreError> {
        let mut slots = self.slots.write();
        let Some(slot) = slots.iter_mut().find(|s| s.manifest.name == name) else {
            drop(slots);
            if self.catalog.read().iter().any(|e| e.manifest.name == name) {
                return Ok(());
            }
            return Err(CoreError::AppNotFound(name.to_string()));
        };

        if slot.status == AppStatus::Stopped {
            return Ok(());
        }
        let _ = slot.stop_tx.send(());
        slot.app.stop();
        slot.status = AppStatus::Stopped;
        slot.status_detail = None;
        slot.started_at = None;
        log::info!("app '{name}' stopped");
        Ok(())
    }

    pub fn start_app(&self, name: &str) -> Result<(), CoreError> {
        let slot_data = {
            let slots = self.slots.read();
            slots.iter().find(|s| s.manifest.name == name).map(|slot| {
                (
                    Arc::clone(&slot.app),
                    slot.manifest.clone(),
                    slot.config.clone(),
                    slot.status.clone(),
                )
            })
        };

        let Some((app, manifest, config, status)) = slot_data else {
            let factory = {
                let catalog = self.catalog.read();
                catalog
                    .iter()
                    .find(|e| e.manifest.name == name)
                    .map(|e| Arc::clone(&e.factory))
            };
            let Some(factory) = factory else {
                log::error!("failed to start app '{name}': app not found");
                return Err(CoreError::AppNotFound(name.to_string()));
            };
            let fw = self.current_framework_config();
            if !fw.apps.contains_key(name) {
                let detail = format!("app '{name}' is not configured; save [apps.{name}] first");
                log::error!("failed to start app '{name}': {detail}");
                return Err(CoreError::Config(detail));
            }
            let app = factory(&fw);
            return self.register(app);
        };

        if status == AppStatus::Running {
            return Ok(());
        }

        let (stop_tx, stop_rx) = bounded::<()>(1);
        Self::wire_subscriptions(&app, &manifest, &stop_rx, &self.bus)?;

        let ctx = AppContext {
            bus: Arc::clone(&self.bus),
            config,
            shutdown: stop_rx,
            auth_service: Arc::clone(&self.user_store),
            config_path: self.config_path.clone(),
            shares: Arc::clone(&self.shares),
        };

        log::info!("starting app '{name}'");
        let result = app.start(ctx);
        let (status, detail) = match &result {
            Ok(()) => (AppStatus::Running, None),
            Err(e) => (AppStatus::Failed, Some(e.to_string())),
        };
        let ok = result.is_ok();
        if !ok {
            // Retry failed: tear down the subscription threads wired above
            // before storing the Failed slot.
            let _ = stop_tx.send(());
        }

        let mut slots = self.slots.write();
        if let Some(slot) = slots.iter_mut().find(|s| s.manifest.name == name) {
            slot.stop_tx = stop_tx;
            slot.status = status;
            slot.status_detail = detail.clone();
            slot.started_at = if ok { Some(Instant::now()) } else { None };
        }
        if ok {
            log::info!("app '{name}' started");
            Ok(())
        } else {
            let detail = detail.unwrap_or_else(|| "unknown error".to_string());
            log::error!("failed to start app '{name}': {detail}");
            Err(CoreError::App(format!(
                "app '{name}' failed to start: {detail}"
            )))
        }
    }

    pub fn restart_app(&self, name: &str) -> Result<(), CoreError> {
        log::info!("restarting app '{name}'");
        let has_slot = self.slots.read().iter().any(|s| s.manifest.name == name);
        if !has_slot && self.catalog.read().iter().any(|e| e.manifest.name == name) {
            return self.start_app(name);
        }
        self.stop_app(name)?;
        std::thread::sleep(std::time::Duration::from_millis(300));
        self.start_app(name)
    }

    /// Load the current `[framework]` section from disk via [`ConfigStore`].
    pub fn framework_section(&self) -> Result<FrameworkSection, CoreError> {
        Ok(ConfigStore::new(&self.config_path).load()?.framework)
    }

    /// Validate and persist the `[framework]` section to disk.
    pub fn update_framework_config(&self, section: &FrameworkSection) -> Result<(), CoreError> {
        ConfigStore::new(&self.config_path).save_framework_section(section)
    }

    pub fn update_config(&self, name: &str, toml_str: &str) -> Result<(), CoreError> {
        let value: toml::Value = toml::from_str(toml_str)
            .map_err(|e| CoreError::Config(format!("TOML parse error: {e}")))?;

        let mut slots = self.slots.write();
        if let Some(slot) = slots.iter_mut().find(|s| s.manifest.name == name) {
            // Persist before mutating the live slot: if the file write fails,
            // the in-memory config stays untouched.
            ConfigStore::new(&self.config_path).save_app_config(name, &value)?;

            slot.config = AppConfig { inner: value };
            log::info!("config updated for app '{name}' — restart to apply");
            return Ok(());
        }
        drop(slots);

        if self.catalog.read().iter().any(|e| e.manifest.name == name) {
            ConfigStore::new(&self.config_path).save_app_config(name, &value)?;
            log::info!("config updated for app '{name}' — restart to apply");
            return Ok(());
        }
        Err(CoreError::AppNotFound(name.to_string()))
    }

    /// Remove an app's persisted config section. Known apps are those with a
    /// registered slot or a catalog entry; an existing slot is stopped and
    /// removed from the registry.
    pub fn clear_app_config(&self, name: &str) -> Result<(), CoreError> {
        let has_slot = self.slots.read().iter().any(|s| s.manifest.name == name);
        let has_catalog = self.catalog.read().iter().any(|e| e.manifest.name == name);
        if !has_slot && !has_catalog {
            return Err(CoreError::AppNotFound(name.to_string()));
        }

        ConfigStore::new(&self.config_path).remove_app_config(name)?;

        if has_slot {
            let removed = {
                let mut slots = self.slots.write();
                slots
                    .iter()
                    .position(|s| s.manifest.name == name)
                    .map(|idx| slots.remove(idx))
            };
            if let Some(slot) = removed {
                let status = slot.status.clone();
                let _ = slot.stop_tx.send(());
                if status != AppStatus::Stopped {
                    slot.app.stop();
                }
                log::info!("app '{name}' stopped");
            }
        }
        log::info!("config removed for app '{name}'");
        Ok(())
    }

    pub fn all_app_infos(&self) -> Vec<AppInfo> {
        self.slots.read().iter().map(|s| s.to_info()).collect()
    }

    pub fn app_info(&self, name: &str) -> Option<AppInfo> {
        self.slots
            .read()
            .iter()
            .find(|s| s.manifest.name == name)
            .map(|s| s.to_info())
    }

    pub fn available_app_infos(&self) -> Vec<AppInfo> {
        let fw = self.current_framework_config();
        let slots = self.slots.read();
        let catalog = self.catalog.read();
        let mut infos = Vec::with_capacity(catalog.len().max(slots.len()));

        for entry in catalog.iter() {
            if let Some(slot) = slots
                .iter()
                .find(|s| s.manifest.name == entry.manifest.name)
            {
                infos.push(slot.to_info());
            } else {
                infos.push(catalog_app_info(&entry.manifest, &fw));
            }
        }
        for slot in slots.iter() {
            if !catalog
                .iter()
                .any(|e| e.manifest.name == slot.manifest.name)
            {
                infos.push(slot.to_info());
            }
        }
        infos
    }

    pub fn available_app_info(&self, name: &str) -> Option<AppInfo> {
        if let Some(info) = self.app_info(name) {
            return Some(info);
        }
        let manifest = self
            .catalog
            .read()
            .iter()
            .find(|e| e.manifest.name == name)
            .map(|e| e.manifest.clone())?;
        let fw = self.current_framework_config();
        Some(catalog_app_info(&manifest, &fw))
    }

    pub fn get(&self, name: &str) -> Option<Arc<dyn App>> {
        self.slots
            .read()
            .iter()
            .find(|s| s.manifest.name == name)
            .map(|s| Arc::clone(&s.app))
    }

    pub fn manifests(&self) -> Vec<AppManifest> {
        self.slots
            .read()
            .iter()
            .map(|s| s.manifest.clone())
            .collect()
    }

    pub fn route_http(&self, req: &HttpRequest) -> HttpResponse {
        let candidates: Vec<Arc<dyn App>> = {
            let slots = self.slots.read();
            slots
                .iter()
                .filter(|slot| slot.status == AppStatus::Running)
                .filter(|slot| {
                    slot.manifest
                        .http_prefix
                        .map(|p| path_matches(p, &req.path))
                        .unwrap_or(false)
                        || slot
                            .manifest
                            .ui_prefix
                            .map(|p| path_matches(p, &req.path))
                            .unwrap_or(false)
                })
                .map(|slot| Arc::clone(&slot.app))
                .collect()
        };

        for app in candidates {
            if let Some(resp) = app.handle_http(req) {
                return resp;
            }
        }
        HttpResponse::not_found(format!("no handler for {}", req.path))
    }

    pub fn stop_all(&self) {
        let mut slots = self.slots.write();
        for slot in slots.iter_mut().rev() {
            if slot.status == AppStatus::Running {
                log::info!("stopping app '{}'", slot.manifest.name);
                let _ = slot.stop_tx.send(());
                slot.app.stop();
                slot.status = AppStatus::Stopped;
            }
        }
        slots.clear();
    }
}

fn path_matches(prefix: &str, path: &str) -> bool {
    if !path.starts_with(prefix) {
        return false;
    }
    let rest = &path[prefix.len()..];
    rest.is_empty() || rest.starts_with('/') || rest.starts_with('?')
}
