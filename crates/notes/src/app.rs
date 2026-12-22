use crate::config::NotesConfig;
use crate::fs_util::lock_key;
use crate::local::LOCAL_NOTES_FILE;
use bytehive_core::html::NOTES_HTML;
use bytehive_core::safefs::{RelPath, SafeRoot};
use bytehive_core::shares::{Role, ShareStore};
use bytehive_core::users::{AuthContext, AuthMethod};
use bytehive_core::{
    App, AppContext, AppManifest, BusMessage, CoreError, HttpRequest, HttpResponse, MessageBus,
    ShareDef,
};
use parking_lot::{Mutex, RwLock};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Captured application state (set on `start`, cleared on `stop`).
#[derive(Clone)]
pub struct NotesState {
    pub config: NotesConfig,
    pub share_store: Arc<ShareStore>,
    pub bus: Arc<MessageBus>,
    /// Normalised notes folder inside the share (`None` = share root).
    pub folder: Option<RelPath>,
    pub max_note_bytes: u64,
    /// Share resolved at startup (configured share id/name). `None` in local
    /// JSON mode (when `share_id` is unset/empty).
    pub target_share_id: Option<String>,
    /// Path of the local JSON store (`<config_dir>/notes.json`).
    pub local_notes_path: PathBuf,
}

pub struct NotesApp {
    pub state: RwLock<Option<NotesState>>,
    /// Per-path write serialisation: path key -> mutex.
    pub(crate) path_locks: Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>,
    /// Serialises all local JSON store mutations and reads.
    pub(crate) json_lock: Mutex<()>,
}

impl Default for NotesApp {
    fn default() -> Self {
        Self {
            state: RwLock::new(None),
            path_locks: Mutex::new(HashMap::new()),
            json_lock: Mutex::new(()),
        }
    }
}

impl NotesApp {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: RwLock::new(None),
            path_locks: Mutex::new(HashMap::new()),
            json_lock: Mutex::new(()),
        })
    }

    pub(crate) fn snapshot(&self) -> Result<NotesState, HttpResponse> {
        self.state
            .read()
            .clone()
            .ok_or_else(|| HttpResponse::internal_error("notes app is not running"))
    }

    pub(crate) fn path_lock_for(&self, share_id: &str, full: &RelPath) -> Arc<Mutex<()>> {
        let key = lock_key(share_id, full);
        let mut map = self.path_locks.lock();
        Arc::clone(
            map.entry(key)
                .or_insert_with(|| Arc::new(Mutex::new(()))),
        )
    }

    pub(crate) fn auth_from_req(req: &HttpRequest) -> Option<AuthContext> {
        if let Some(ctx) = &req.auth {
            if !ctx.username.trim().is_empty() {
                return Some(ctx.clone());
            }
        }
        let user = req
            .headers
            .get("x-bytehive-user")
            .map(|s| s.trim().to_string())
            .unwrap_or_default();
        if user.is_empty() {
            return None;
        }
        let role = req
            .headers
            .get("x-bytehive-role")
            .map(|s| s.trim())
            .unwrap_or("");
        let groups = match role {
            "admin" => vec!["admin".to_string(), "user".to_string()],
            "user" => vec!["user".to_string()],
            _ => Vec::new(),
        };
        Some(AuthContext {
            username: user.clone(),
            display_name: user,
            groups,
            method: AuthMethod::DevMode,
        })
    }

    /// Resolve the configured target share (share-backed mode). Local JSON
    /// mode never calls this; there is no "first share" fallback anymore.
    pub(crate) fn resolve_share(
        state: &NotesState,
        _auth: &AuthContext,
    ) -> Result<ShareDef, HttpResponse> {
        let store = &state.share_store;
        let sel = state.config.target_share().ok_or_else(|| {
            HttpResponse::internal_error("notes local mode has no target share")
        })?;
        store
            .get_share(&sel)
            .or_else(|| store.share_by_name(&sel))
            .ok_or_else(|| HttpResponse::not_found("configured share not found"))
    }

    pub(crate) fn open_share_root(share: &ShareDef) -> Result<SafeRoot, HttpResponse> {
        match SafeRoot::open(Path::new(&share.path)) {
            Ok(safe) => Ok(safe),
            Err(e) => {
                log::warn!("notes: cannot open share root {:?}: {e}", share.path);
                Err(HttpResponse::not_found("share root unavailable"))
            }
        }
    }

    pub(crate) fn role_at(
        state: &NotesState,
        auth: &AuthContext,
        share_id: &str,
        rel: &RelPath,
    ) -> Role {
        state.share_store.role_at(auth, share_id, rel)
    }

    pub(crate) fn publish_bus(
        state: &NotesState,
        topic: &str,
        payload: serde_json::Value,
    ) {
        state.bus.publish("notes", topic, payload);
    }
}

pub(crate) fn share_accessible(
    store: &ShareStore,
    auth: &AuthContext,
    share: &ShareDef,
) -> bool {
    if auth.is_admin() || share.owner == auth.username {
        return true;
    }
    store
        .regions_for(auth, &share.id)
        .iter()
        .any(|(_, role)| role.can_read())
}

fn resolve_start_share(store: &ShareStore, cfg: &NotesConfig) -> Option<ShareDef> {
    let sel = cfg.target_share()?;
    let found = store
        .get_share(&sel)
        .or_else(|| store.share_by_name(&sel));
    if found.is_none() {
        log::warn!("notes: configured share '{sel}' not found");
    }
    found
}

fn config_dir_from_path(config_path: &Path) -> PathBuf {
    if config_path.is_dir() {
        config_path.to_path_buf()
    } else {
        config_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf()
    }
}

impl App for NotesApp {
    fn manifest(&self) -> AppManifest {
        AppManifest {
            name: "notes",
            version: env!("CARGO_PKG_VERSION"),
            description: "Markdown notes — create, edit and search .md notes in a shared folder.",
            http_prefix: Some("/api/notes"),
            ui_prefix: Some("/apps/notes"),
            nav_label: "Notes",
            nav_icon: "\u{1F4DD}",
            show_in_nav: true,
            subscriptions: &[],
            publishes: &[
                "notes.created",
                "notes.updated",
                "notes.deleted",
                "notes.renamed",
            ],
        }
    }

    fn start(&self, ctx: AppContext) -> Result<(), CoreError> {
        let cfg: NotesConfig = ctx
            .config
            .get()
            .map_err(|e| CoreError::Config(format!("notes config: {e}")))?;
        let max_note_bytes = cfg.max_bytes();
        let store = Arc::clone(&ctx.shares);
        let bus = Arc::clone(&ctx.bus);
        let config_dir = config_dir_from_path(&ctx.config_path);
        let local_notes_path = config_dir.join(LOCAL_NOTES_FILE);
        let is_local = cfg.target_share().is_none();
        // `folder` applies to share-backed mode only; ignored in local mode.
        let folder = if is_local {
            None
        } else {
            cfg.folder_rel()
                .map_err(|e| CoreError::Config(format!("notes config: {e}")))?
        };

        let resolved = if is_local {
            None
        } else {
            resolve_start_share(&store, &cfg)
        };
        if is_local {
            if let Some(parent) = local_notes_path.parent() {
                if !parent.as_os_str().is_empty() {
                    if let Err(e) = std::fs::create_dir_all(parent) {
                        log::warn!(
                            "notes: cannot create local store directory {:?}: {e}",
                            parent
                        );
                    }
                }
            }
            log::info!(
                "notes started: local JSON store {:?} (folder config ignored)",
                local_notes_path
            );
        } else if let Some(share) = &resolved {
            match SafeRoot::open(Path::new(&share.path)) {
                Ok(_) => log::info!(
                    "notes started: share '{}' ({}) folder={:?}",
                    share.name,
                    share.id,
                    folder,
                ),
                Err(e) => log::warn!(
                    "notes: share '{}' root {:?} is not safely openable: {e}",
                    share.name,
                    share.path
                ),
            }
        }

        *self.state.write() = Some(NotesState {
            config: cfg,
            share_store: store,
            bus,
            folder,
            max_note_bytes,
            target_share_id: resolved.map(|s| s.id),
            local_notes_path,
        });
        Ok(())
    }

    fn stop(&self) {
        *self.state.write() = None;
        log::info!("notes stopped");
    }

    fn handle_http(&self, req: &HttpRequest) -> Option<HttpResponse> {
        if req.path == "/apps/notes" || req.path.starts_with("/apps/notes/") {
            return Some(HttpResponse::ok_html(NOTES_HTML));
        }
        let sub = req.path.strip_prefix("/api/notes")?;

        // Every API endpoint requires a non-empty authenticated user.
        let auth = match Self::auth_from_req(req) {
            Some(a) => a,
            None => return Some(HttpResponse::unauthorized()),
        };

        match (req.method.as_str(), sub) {
            ("GET", "/list") => Some(self.handle_list(req, &auth)),
            ("GET", "/read") => Some(self.handle_read(req, &auth)),
            ("POST", "/write") => Some(self.handle_write(req, &auth)),
            ("POST", "/mkdir") => Some(self.handle_mkdir(req, &auth)),
            ("POST", "/rename") => Some(self.handle_rename(req, &auth)),
            ("GET", "/search") => Some(self.handle_search(req, &auth)),
            ("DELETE", "/delete") => Some(self.handle_delete(req, &auth)),
            _ => None,
        }
    }

    fn on_message(&self, _msg: &Arc<BusMessage>) {}
}
