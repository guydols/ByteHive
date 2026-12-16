use crate::config::NotesConfig;
use crate::fs_util::lock_key;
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
    /// Share resolved at startup (configured share id/name, or first share).
    pub target_share_id: Option<String>,
}

pub struct NotesApp {
    pub state: RwLock<Option<NotesState>>,
    /// Per-path write serialisation: path key -> mutex.
    pub(crate) path_locks: Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>,
}

impl Default for NotesApp {
    fn default() -> Self {
        Self {
            state: RwLock::new(None),
            path_locks: Mutex::new(HashMap::new()),
        }
    }
}

impl NotesApp {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: RwLock::new(None),
            path_locks: Mutex::new(HashMap::new()),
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

    /// Resolve the target share for a request. Configured `share_id` (id or
    /// name) always wins; otherwise the first share accessible to the caller,
    /// falling back to the first configured share so per-path ACL checks still
    /// produce a clean 403/empty result.
    pub(crate) fn resolve_share(
        state: &NotesState,
        auth: &AuthContext,
    ) -> Result<ShareDef, HttpResponse> {
        let store = &state.share_store;
        if let Some(sel) = state.config.target_share() {
            return store
                .get_share(&sel)
                .or_else(|| store.share_by_name(&sel))
                .ok_or_else(|| HttpResponse::not_found("configured share not found"));
        }
        let shares = store.shares();
        if shares.is_empty() {
            return Err(no_shares_response());
        }
        if let Some(s) = shares
            .iter()
            .find(|s| share_accessible(store, auth, s))
        {
            return Ok(s.clone());
        }
        Ok(shares.into_iter().next().expect("non-empty"))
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

fn no_shares_response() -> HttpResponse {
    HttpResponse {
        status: 503,
        content_type: "application/json; charset=utf-8".into(),
        headers: HashMap::new(),
        body: serde_json::to_vec(&serde_json::json!({
            "error": "no shares configured for notes"
        }))
        .unwrap_or_default(),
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
    if let Some(sel) = cfg.target_share() {
        let found = store
            .get_share(&sel)
            .or_else(|| store.share_by_name(&sel));
        if found.is_none() {
            log::warn!("notes: configured share '{sel}' not found");
        }
        return found;
    }
    let first = store.shares().into_iter().next();
    if first.is_none() {
        log::warn!(
            "notes: no shares configured; the notes API will fail until a share is available"
        );
    }
    first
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
            publishes: &["notes.created", "notes.updated", "notes.deleted"],
        }
    }

    fn start(&self, ctx: AppContext) -> Result<(), CoreError> {
        let cfg: NotesConfig = ctx
            .config
            .get()
            .map_err(|e| CoreError::Config(format!("notes config: {e}")))?;
        let folder = cfg
            .folder_rel()
            .map_err(|e| CoreError::Config(format!("notes config: {e}")))?;
        let max_note_bytes = cfg.max_bytes();
        let store = Arc::clone(&ctx.shares);
        let bus = Arc::clone(&ctx.bus);

        let resolved = resolve_start_share(&store, &cfg);
        if let Some(share) = &resolved {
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
            ("GET", "/search") => Some(self.handle_search(req, &auth)),
            ("DELETE", "/delete") => Some(self.handle_delete(req, &auth)),
            _ => None,
        }
    }

    fn on_message(&self, _msg: &Arc<BusMessage>) {}
}
