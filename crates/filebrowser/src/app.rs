use crate::config::FileBrowserConfig;
use crate::crypto::now_ms;
use crate::fs_util::CachedDirSize;
use crate::http_util::query_param;
use crate::share::PublicLink;
use bytehive_core::safefs::{RelPath, SafeRoot};
use bytehive_core::shares::{Role, ShareStore};
use bytehive_core::users::{AuthContext, AuthMethod, UserStore};
use bytehive_core::{
    App, AppContext, AppManifest, BusMessage, CoreError, FrameworkConfig, HttpRequest, HttpResponse,
    TrashManager,
};
use parking_lot::RwLock;
use serde_json::Value;
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// Maximum failed password attempts per link token within the window.
pub const SHARE_PASSWORD_MAX_ATTEMPTS: u32 = 5;
/// Password attempt window (15 minutes).
pub const SHARE_PASSWORD_WINDOW_MS: u64 = 15 * 60 * 1000;

#[derive(Debug, Clone, Copy)]
pub struct PasswordAttempt {
    pub count: u32,
    pub window_start_ms: u64,
}

/// Runtime state while the app is started. Paths come from the configured
/// share definitions (`ShareStore`); there is no single legacy root.
pub struct Inner {
    pub max_upload_bytes: u64,
    pub allow_delete: bool,
}

#[derive(Clone)]
pub(crate) struct RequestScope {
    pub root: PathBuf,
    pub share_id: Option<String>,
    pub auth: Option<AuthContext>,
}

pub struct FileBrowserApp {
    pub inner: RwLock<Option<Inner>>,

    /// Public download links (still served at `GET /shares`).
    pub shares: Arc<RwLock<HashMap<String, PublicLink>>>,
    pub dir_size_cache: Arc<RwLock<HashMap<PathBuf, CachedDirSize>>>,
    /// Multi-share ACL store. Replaced with `AppContext.shares` on start.
    pub share_store: RwLock<Arc<ShareStore>>,
    /// Message bus captured on start; publishes share/grant change events.
    pub bus: RwLock<Option<Arc<bytehive_core::MessageBus>>>,
    /// Real user/group store; used to revalidate link creators and list
    /// principals.
    pub auth_service: RwLock<Option<Arc<UserStore>>>,
    pub password_attempts: Arc<RwLock<HashMap<String, PasswordAttempt>>>,
    /// Persistence path for public links (`<config_dir>/filebrowser_links.json`).
    links_path: Arc<RwLock<Option<PathBuf>>>,
    /// Per-share trash managers keyed by share id, with their root path.
    trash_managers: Arc<RwLock<HashMap<String, (PathBuf, Arc<TrashManager>)>>>,
    filesync_trash_expiry_days: Option<u64>,
}

fn atomic_write_links(path: &Path, map: &HashMap<String, PublicLink>) -> std::io::Result<()> {
    let mut links: Vec<&PublicLink> = map.values().collect();
    links.sort_by(|a, b| a.token.cmp(&b.token));
    let data = serde_json::to_vec_pretty(&links)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    static NEXT_TMP: AtomicU64 = AtomicU64::new(1);
    let seq = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "filebrowser_links.json".into());
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = path.with_file_name(format!(
        ".{file_name}.tmp.{}.{}.{}",
        std::process::id(),
        seq,
        nanos
    ));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    let write_res = (|| -> std::io::Result<()> {
        f.write_all(&data)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        drop(f);
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    drop(f);
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

pub(crate) fn persist_links_to(
    path: Option<&Path>,
    map: &HashMap<String, PublicLink>,
) -> Result<(), String> {
    match path {
        Some(p) => atomic_write_links(p, map).map_err(|e| e.to_string()),
        None => Ok(()),
    }
}

fn load_links_from(path: &Path) -> Vec<PublicLink> {
    match std::fs::read(path) {
        Ok(bytes) => match serde_json::from_slice::<Vec<PublicLink>>(&bytes) {
            Ok(links) => links,
            Err(e) => {
                log::error!(
                    "filebrowser: failed to parse public links file {}: {}; starting with no links",
                    path.display(),
                    e
                );
                Vec::new()
            }
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => {
            log::warn!(
                "filebrowser: failed to read public links file {}: {}; starting with no links",
                path.display(),
                e
            );
            Vec::new()
        }
    }
}

impl FileBrowserApp {
    pub fn new(fw_config: &FrameworkConfig) -> Arc<Self> {
        let filesync_cfg = fw_config.apps.get("filesync");

        let filesync_trash_expiry_days = filesync_cfg
            .and_then(|v| v.get("trash_expiry_days"))
            .and_then(|v| v.as_integer())
            .map(|v| v as u64);

        let shares = ShareStore::from_config(fw_config, None);

        Arc::new(Self {
            inner: RwLock::new(None),
            shares: Arc::new(RwLock::new(HashMap::new())),
            dir_size_cache: crate::fs_util::new_dir_size_cache(),
            share_store: RwLock::new(shares),
            bus: RwLock::new(None),
            auth_service: RwLock::new(None),
            password_attempts: Arc::new(RwLock::new(HashMap::new())),
            links_path: Arc::new(RwLock::new(None)),
            trash_managers: Arc::new(RwLock::new(HashMap::new())),
            filesync_trash_expiry_days,
        })
    }

    pub fn root(&self) -> Option<PathBuf> {
        if self.inner.read().is_none() {
            return None;
        }
        self.share_store
            .read()
            .shares()
            .first()
            .map(|s| PathBuf::from(&s.path))
    }

    /// Clone the shared dir-size cache handle.
    pub fn dir_size_cache_handle(&self) -> Arc<RwLock<HashMap<PathBuf, CachedDirSize>>> {
        Arc::clone(&self.dir_size_cache)
    }

    pub fn share_store(&self) -> Arc<ShareStore> {
        self.share_store.read().clone()
    }

    pub fn set_share_store(&self, store: Arc<ShareStore>) {
        *self.share_store.write() = store;
    }

    pub(crate) fn links_path_snapshot(&self) -> Option<PathBuf> {
        self.links_path.read().clone()
    }

    pub(crate) fn persist_links(&self, map: &HashMap<String, PublicLink>) -> Result<(), String> {
        persist_links_to(self.links_path_snapshot().as_deref(), map)
    }

    pub(crate) fn trash_manager_for_share(
        &self,
        share_id: &str,
        root: &Path,
    ) -> Option<Arc<TrashManager>> {
        {
            let guard = self.inner.read();
            guard.as_ref()?;
        }
        let mut map = self.trash_managers.write();
        if let Some((stored_root, mgr)) = map.get(share_id) {
            if stored_root == root {
                return Some(Arc::clone(mgr));
            }
        }
        let mgr = TrashManager::new(root.to_path_buf(), self.filesync_trash_expiry_days);
        map.insert(share_id.to_string(), (root.to_path_buf(), Arc::clone(&mgr)));
        Some(mgr)
    }

    pub(crate) fn forget_trash_manager(&self, share_id: &str) {
        self.trash_managers.write().remove(share_id);
    }

    pub(crate) fn publish_bus(&self, topic: &str, payload: Value) {
        if let Some(bus) = self.bus.read().clone() {
            bus.publish("filebrowser", topic, payload);
        }
    }

    pub(crate) fn audit(&self, topic: &str, payload: Value, log_line: &str) {
        self.publish_bus(topic, payload);
        log::info!(target: "audit", "{}", log_line);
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
            .cloned()
            .unwrap_or_default();
        let user = user.trim();
        if user.is_empty() {
            return None;
        }
        let role = req
            .headers
            .get("x-bytehive-role")
            .map(|s| s.as_str())
            .unwrap_or("");
        let groups = match role {
            "admin" => vec!["admin".to_string(), "user".to_string()],
            "user" => vec!["user".to_string()],
            _ => Vec::new(),
        };
        Some(AuthContext {
            username: user.to_string(),
            display_name: user.to_string(),
            groups,
            method: AuthMethod::DevMode,
        })
    }

    pub(crate) fn resolve_scope(&self, req: &HttpRequest) -> Result<RequestScope, HttpResponse> {
        if self.inner.read().is_none() {
            return Err(HttpResponse::internal_error("not running"));
        }
        let store = self.share_store.read().clone();
        if store.shares().is_empty() {
            return Err(HttpResponse::conflict("no shares configured"));
        }
        let auth = Self::auth_from_req(req).ok_or_else(HttpResponse::unauthorized)?;
        let explicit = query_param(&req.query, "share")
            .or_else(|| req.headers.get("x-bytehive-share").cloned())
            .or_else(|| req.headers.get("share").cloned())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let chosen = if let Some(sel) = explicit {
            store
                .get_share(&sel)
                .or_else(|| store.share_by_name(&sel))
                .ok_or_else(|| HttpResponse::not_found("share not found"))?
        } else {
            let mut accessible: Vec<_> = store
                .shares()
                .into_iter()
                .filter(|s| {
                    auth.is_admin()
                        || s.owner == auth.username
                        || store
                            .regions_for(&auth, &s.id)
                            .iter()
                            .any(|(_, r)| r.can_read())
                })
                .collect();
            if accessible.len() == 1 {
                accessible.pop().unwrap()
            } else if store.shares().len() == 1 {
                store.shares().into_iter().next().unwrap()
            } else {
                return Err(HttpResponse::not_found("share parameter required"));
            }
        };
        Ok(RequestScope {
            root: PathBuf::from(&chosen.path),
            share_id: Some(chosen.id),
            auth: Some(auth),
        })
    }

    pub(crate) fn scope_is_owner_or_admin(&self, scope: &RequestScope) -> bool {
        let Some(auth) = &scope.auth else {
            return false;
        };
        if auth.is_admin() {
            return true;
        }
        let Some(id) = &scope.share_id else {
            return false;
        };
        self.share_store
            .read()
            .get_share(id)
            .map(|s| s.owner == auth.username)
            .unwrap_or(false)
    }

    pub(crate) fn scope_can_access_share(&self, scope: &RequestScope) -> bool {
        if self.scope_is_owner_or_admin(scope) {
            return true;
        }
        let (Some(auth), Some(id)) = (&scope.auth, &scope.share_id) else {
            return false;
        };
        self.share_store
            .read()
            .regions_for(auth, id)
            .iter()
            .any(|(_, r)| r.can_read())
    }

    pub(crate) fn scope_role(&self, scope: &RequestScope, rp: Option<&RelPath>) -> Role {
        let (Some(auth), Some(id)) = (&scope.auth, &scope.share_id) else {
            return Role::None;
        };
        let store = self.share_store.read();
        match rp {
            Some(p) => store.role_at(auth, id, p),
            None => store.root_role(auth, id),
        }
    }

    pub(crate) fn scope_actor(&self, scope: &RequestScope) -> String {
        scope
            .auth
            .as_ref()
            .map(|a| a.username.clone())
            .unwrap_or_default()
    }

    pub(crate) fn scope_share_id(&self, scope: &RequestScope) -> String {
        scope.share_id.clone().unwrap_or_default()
    }

    pub(crate) fn check_read(
        &self,
        scope: &RequestScope,
        rp: Option<&RelPath>,
    ) -> Result<(), HttpResponse> {
        if self.scope_role(scope, rp).can_read() {
            Ok(())
        } else {
            Err(HttpResponse::forbidden())
        }
    }

    pub(crate) fn check_write(
        &self,
        scope: &RequestScope,
        rp: Option<&RelPath>,
        is_dir: bool,
    ) -> Result<(), HttpResponse> {
        if !self.scope_role(scope, rp).can_write() {
            return Err(HttpResponse::forbidden());
        }
        if is_dir {
            if let (Some(auth), Some(id), Some(path)) = (&scope.auth, &scope.share_id, rp) {
                if self
                    .share_store
                    .read()
                    .has_descendant_below_editor(auth, id, path)
                {
                    return Err(HttpResponse::conflict(
                        "directory contains a path you cannot modify (needs editor)",
                    ));
                }
            }
        }
        Ok(())
    }

    /// Password attempt rate-limit check (per link token).
    pub fn password_attempt_allowed(&self, token: &str) -> bool {
        let now = now_ms();
        let mut map = self.password_attempts.write();
        match map.get(token) {
            None => true,
            Some(a) if now.saturating_sub(a.window_start_ms) >= SHARE_PASSWORD_WINDOW_MS => {
                map.remove(token);
                true
            }
            Some(a) => a.count < SHARE_PASSWORD_MAX_ATTEMPTS,
        }
    }

    pub fn record_password_failure(&self, token: &str) {
        let now = now_ms();
        let mut map = self.password_attempts.write();
        match map.get_mut(token) {
            Some(a) if now.saturating_sub(a.window_start_ms) < SHARE_PASSWORD_WINDOW_MS => {
                a.count = a.count.saturating_add(1);
            }
            _ => {
                map.insert(
                    token.to_string(),
                    PasswordAttempt {
                        count: 1,
                        window_start_ms: now,
                    },
                );
            }
        }
    }

    pub fn clear_password_failures(&self, token: &str) {
        self.password_attempts.write().remove(token);
    }

    fn load_links(&self, path: Option<&Path>) {
        let some_path = match path {
            Some(p) => p,
            None => {
                *self.shares.write() = HashMap::new();
                return;
            }
        };
        let loaded = load_links_from(some_path);
        let now = now_ms();
        let before = loaded.len();
        let mut map = HashMap::new();
        for link in loaded {
            if link.is_expired_at(now) || link.share_id.trim().is_empty() {
                continue;
            }
            map.insert(link.token.clone(), link);
        }
        let pruned = map.len() != before;
        *self.shares.write() = map;
        if pruned {
            let guard = self.shares.read();
            if let Err(e) = persist_links_to(Some(some_path), &guard) {
                log::warn!(
                    "filebrowser: failed to persist pruned public links to {}: {}",
                    some_path.display(),
                    e
                );
            }
        }
    }
}

impl App for FileBrowserApp {
    fn manifest(&self) -> AppManifest {
        AppManifest {
            name: "filebrowser",
            version: env!("CARGO_PKG_VERSION"),
            description: "Web file browser — browse, upload, download and share files.",
            http_prefix: Some("/api/filebrowser"),
            ui_prefix: Some("/apps/filebrowser"),
            nav_label: "Files",
            nav_icon: "\u{1F5C2}",
            show_in_nav: true,
            subscriptions: &[],
            publishes: &[
                "security.share.created",
                "security.share.revoked",
                "share.created",
                "share.deleted",
                "grant_added",
                "grant_revoked",
                "filebrowser.upload",
                "filebrowser.download",
                "filebrowser.mkdir",
                "filebrowser.delete",
                "filebrowser.rename",
                "filebrowser.write",
                "filebrowser.copy",
                "filebrowser.restore",
            ],
        }
    }

    fn start(&self, ctx: AppContext) -> Result<(), CoreError> {
        let cfg: FileBrowserConfig = ctx.config.get().unwrap_or_default();
        *self.share_store.write() = Arc::clone(&ctx.shares);
        *self.bus.write() = Some(Arc::clone(&ctx.bus));
        *self.auth_service.write() = Some(Arc::clone(&ctx.auth_service));

        let parent = ctx.config_path.parent().unwrap_or_else(|| Path::new("."));
        let config_dir = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        let links_path = config_dir.join("filebrowser_links.json");
        *self.links_path.write() = Some(links_path.clone());
        self.load_links(Some(&links_path));

        let mut managers: HashMap<String, (PathBuf, Arc<TrashManager>)> = HashMap::new();
        let mut scan_roots: Vec<PathBuf> = Vec::new();
        for share in ctx.shares.shares() {
            let root = PathBuf::from(&share.path);
            if SafeRoot::open(&root).is_err() {
                std::fs::create_dir_all(&root).map_err(CoreError::Io)?;
            }
            // Reject symlink roots / non-directories up front (no symlinks ever).
            SafeRoot::open(&root).map_err(CoreError::Io)?;
            managers.insert(
                share.id.clone(),
                (
                    root.clone(),
                    TrashManager::new(root.clone(), self.filesync_trash_expiry_days),
                ),
            );
            if !scan_roots.contains(&root) {
                scan_roots.push(root);
            }
        }
        *self.trash_managers.write() = managers;
        *self.inner.write() = Some(Inner {
            max_upload_bytes: cfg.max_upload_mb * 1024 * 1024,
            allow_delete: cfg.allow_delete,
        });

        // Active background BFS: scan every current share root at startup so
        // `ls` stays non-blocking (cache hits via `cached_dir_size_fast`).
        if !scan_roots.is_empty() {
            let scan_cache = Arc::clone(&self.dir_size_cache);
            let shutdown3 = ctx.shutdown.clone();
            std::thread::Builder::new()
                .name("filebrowser-dirsize-scan".into())
                .spawn(move || {
                    let should_stop = || shutdown3.try_recv().is_ok();
                    for scan_root in scan_roots {
                        if should_stop() {
                            break;
                        }
                        let n = crate::fs_util::scan_tree_into_cache(
                            &scan_root,
                            &scan_cache,
                            Some(&should_stop as &dyn Fn() -> bool),
                        );
                        log::info!(
                            "filebrowser-dirsize-scan done root={:?} dirs={}",
                            scan_root,
                            n
                        );
                    }
                })
                .map_err(CoreError::Io)?;
        }

        let shares_arc = Arc::clone(&self.shares);
        let links_path_gc = Arc::clone(&self.links_path);
        let shutdown = ctx.shutdown.clone();
        std::thread::Builder::new()
            .name("filebrowser-gc".into())
            .spawn(move || loop {
                if shutdown
                    .recv_timeout(std::time::Duration::from_secs(300))
                    .is_ok()
                {
                    break;
                }
                let path_opt = links_path_gc.read().clone();
                let now = crate::crypto::now_ms();
                let mut guard = shares_arc.write();
                let needs_prune = guard
                    .values()
                    .any(|s| s.is_expired_at(now) || s.share_id.trim().is_empty());
                if needs_prune {
                    let backup = guard.clone();
                    guard.retain(|_, s| !s.is_expired_at(now) && !s.share_id.trim().is_empty());
                    if let Err(e) = persist_links_to(path_opt.as_deref(), &guard) {
                        log::error!(
                            "filebrowser: failed to persist pruned public links during GC: {}",
                            e
                        );
                        *guard = backup;
                    }
                }
            })
            .map_err(CoreError::Io)?;

        if self
            .filesync_trash_expiry_days
            .map(|d| d > 0)
            .unwrap_or(false)
        {
            let shares_gc = Arc::clone(&ctx.shares);
            let managers_gc = Arc::clone(&self.trash_managers);
            let expiry_days = self.filesync_trash_expiry_days;
            let shutdown2 = ctx.shutdown.clone();
            std::thread::Builder::new()
                .name("filebrowser-trash-gc".into())
                .spawn(move || loop {
                    if shutdown2
                        .recv_timeout(std::time::Duration::from_secs(3600))
                        .is_ok()
                    {
                        break;
                    }
                    for share in shares_gc.shares() {
                        let root = PathBuf::from(&share.path);
                        let tm = {
                            let mut map = managers_gc.write();
                            match map.get(&share.id) {
                                Some((stored, tm)) if stored == &root => Arc::clone(tm),
                                _ => {
                                    let tm = TrashManager::new(root.clone(), expiry_days);
                                    map.insert(share.id.clone(), (root, Arc::clone(&tm)));
                                    tm
                                }
                            }
                        };
                        tm.purge_expired();
                    }
                })
                .map_err(CoreError::Io)?;
        }

        log::info!(
            "filebrowser started, shares = {}",
            self.share_store.read().shares().len()
        );
        Ok(())
    }

    fn stop(&self) {
        *self.inner.write() = None;
        self.trash_managers.write().clear();
        log::info!("filebrowser stopped");
    }

    fn handle_http(&self, req: &HttpRequest) -> Option<HttpResponse> {
        let sub = req
            .path
            .strip_prefix("/api/filebrowser")
            .unwrap_or(&req.path);

        if req.path == "/apps/filebrowser" || req.path.starts_with("/apps/filebrowser/") {
            if req.method == "GET" {
                let mut headers = HashMap::new();
                headers.insert("location".into(), "/#files".into());
                return Some(HttpResponse {
                    status: 302,
                    content_type: "text/plain; charset=utf-8".into(),
                    headers,
                    body: Vec::new(),
                });
            }
            return None;
        }

        if let Some(token) = sub.strip_prefix("/s/").map(|s| s.trim_end_matches('/')) {
            return Some(self.handle_share_access(req, token));
        }

        let auth = Self::auth_from_req(req);
        let user = auth
            .as_ref()
            .map(|a| a.username.clone())
            .unwrap_or_default();
        let role = if let Some(a) = &auth {
            if a.is_admin() {
                "admin".to_string()
            } else if a.can_write() {
                "user".to_string()
            } else {
                "readonly".to_string()
            }
        } else {
            req.headers
                .get("x-bytehive-role")
                .cloned()
                .unwrap_or_default()
        };

        if user.is_empty() {
            return Some(HttpResponse::unauthorized());
        }

        let is_readonly = role == "readonly";

        match (req.method.as_str(), sub) {
            ("GET", "/status") => Some(self.handle_status()),
            ("GET", "/spaces-defs") => Some(self.handle_spaces_defs(req)),
            ("POST", "/spaces") => Some(self.handle_create_space(req)),
            ("POST", sub) if sub.starts_with("/spaces/") && sub.ends_with("/adopt") => {
                let id = sub
                    .trim_start_matches("/spaces/")
                    .trim_end_matches("/adopt");
                Some(self.handle_adopt_space(req, id))
            }
            ("DELETE", sub) if sub.starts_with("/spaces/") => {
                let id = sub.trim_start_matches("/spaces/");
                Some(self.handle_delete_space(req, id))
            }
            ("GET", "/space-grants") => Some(self.handle_list_space_grants(req)),
            ("POST", "/space-grants") => Some(self.handle_add_space_grant(req)),
            ("DELETE", "/space-grants") => Some(self.handle_remove_space_grant(req)),
            ("GET", "/principals") => Some(self.handle_principals(req)),
            ("GET", "/ls") => Some(self.handle_ls(req)),
            ("GET", "/download") => Some(self.handle_download(req)),
            ("POST", "/download-zip") => {
                if is_readonly {
                    return Some(HttpResponse::unauthorized());
                }
                Some(self.handle_download_zip(req))
            }
            ("POST", "/upload") => {
                if is_readonly {
                    return Some(HttpResponse::unauthorized());
                }
                Some(self.handle_upload(req))
            }
            ("POST", "/mkdir") => {
                if is_readonly {
                    return Some(HttpResponse::unauthorized());
                }
                Some(self.handle_mkdir(req))
            }
            ("DELETE", "/delete") => {
                if is_readonly {
                    return Some(HttpResponse::unauthorized());
                }
                Some(self.handle_delete(req))
            }
            ("POST", "/batch-delete") => {
                if is_readonly {
                    return Some(HttpResponse::unauthorized());
                }
                Some(self.handle_batch_delete(req, &user))
            }
            ("POST", "/rename") => {
                if is_readonly {
                    return Some(HttpResponse::unauthorized());
                }
                Some(self.handle_rename(req))
            }
            ("POST", "/share") => {
                if is_readonly {
                    return Some(HttpResponse::unauthorized());
                }
                Some(self.handle_create_share(req, &user))
            }
            ("POST", "/batch-share") => {
                if is_readonly {
                    return Some(HttpResponse::unauthorized());
                }
                Some(self.handle_batch_share(req, &user))
            }
            ("GET", "/shares") => Some(self.handle_list_shares(&role)),
            ("DELETE", "/share") => {
                if is_readonly {
                    return Some(HttpResponse::unauthorized());
                }
                Some(self.handle_delete_share(req, &user, &role))
            }
            ("GET", "/preview") => Some(self.handle_preview(req)),
            ("GET", "/read") => Some(self.handle_read(req)),
            ("POST", "/write") => {
                if is_readonly {
                    return Some(HttpResponse::unauthorized());
                }
                Some(self.handle_write(req))
            }
            ("POST", "/copy") => {
                if is_readonly {
                    return Some(HttpResponse::unauthorized());
                }
                Some(self.handle_copy(req))
            }
            ("POST", "/batch-copy") => {
                if is_readonly {
                    return Some(HttpResponse::unauthorized());
                }
                Some(self.handle_batch_copy(req))
            }
            ("GET", "/search") => Some(self.handle_search(req)),
            ("GET", "/thumb") => Some(self.handle_thumb(req)),
            ("GET", "/detect") => Some(self.handle_detect(req)),
            ("GET", "/trash") => Some(self.handle_trash_list(req)),
            ("POST", sub) if sub.starts_with("/trash/") && sub.ends_with("/restore") => {
                if is_readonly {
                    return Some(HttpResponse::unauthorized());
                }
                let id = sub
                    .trim_start_matches("/trash/")
                    .trim_end_matches("/restore");
                Some(self.handle_trash_restore(id, req))
            }
            ("DELETE", sub) if sub.starts_with("/trash/") => {
                if is_readonly {
                    return Some(HttpResponse::unauthorized());
                }
                let id = sub.trim_start_matches("/trash/");
                Some(self.handle_trash_purge_entry(id, req))
            }
            ("DELETE", "/trash") => {
                if is_readonly {
                    return Some(HttpResponse::unauthorized());
                }
                Some(self.handle_trash_empty(req))
            }
            ("POST", "/trash/purge-expired") => {
                if is_readonly {
                    return Some(HttpResponse::unauthorized());
                }
                Some(self.handle_trash_purge_expired(req))
            }
            _ => None,
        }
    }

    fn on_message(&self, _msg: &Arc<BusMessage>) {}
}

#[cfg(test)]
#[path = "../tests/unit/unit_test_app.rs"]
mod tests;
