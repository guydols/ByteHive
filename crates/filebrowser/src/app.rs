use crate::config::FileBrowserConfig;
use crate::crypto::now_ms;
use crate::fs_util::CachedDirSize;
use crate::http_util::query_param;
use crate::share::PublicLink;
use bytehive_core::html::FILEBROWSER_HTML;
use bytehive_core::safefs::RelPath;
use bytehive_core::shares::{Role, ShareStore};
use bytehive_core::users::{AuthContext, AuthMethod, UserStore};
use bytehive_core::{
    App, AppContext, AppManifest, BusMessage, CoreError, FrameworkConfig, HttpRequest, HttpResponse,
};
use parking_lot::RwLock;
use std::collections::HashMap;
use std::path::PathBuf;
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

pub struct Inner {
    pub root: PathBuf,
    pub max_upload_bytes: u64,
    pub allow_delete: bool,
    pub trash_manager: std::sync::Arc<bytehive_core::TrashManager>,
}

#[derive(Clone)]
pub(crate) struct RequestScope {
    pub root: PathBuf,
    pub legacy: bool,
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
    /// Real user/group store; used to revalidate link creators.
    pub auth_service: RwLock<Option<Arc<UserStore>>>,
    pub password_attempts: Arc<RwLock<HashMap<String, PasswordAttempt>>>,
    filesync_root: Option<PathBuf>,
    filesync_trash_expiry_days: Option<u64>,
}

impl FileBrowserApp {
    pub fn new(fw_config: &FrameworkConfig) -> Arc<Self> {
        let filesync_cfg = fw_config.apps.get("filesync");

        let filesync_root = filesync_cfg
            .and_then(|v| v.get("root"))
            .and_then(|v| v.as_str())
            .map(PathBuf::from);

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
            filesync_root,
            filesync_trash_expiry_days,
        })
    }

    pub fn root(&self) -> Option<PathBuf> {
        self.inner.read().as_ref().map(|i| i.root.clone())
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

    pub(crate) fn publish_bus(&self, topic: &str, payload: serde_json::Value) {
        if let Some(bus) = self.bus.read().clone() {
            bus.publish("filebrowser", topic, payload);
        }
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
        let inner_root = self
            .inner
            .read()
            .as_ref()
            .map(|i| i.root.clone())
            .ok_or_else(|| HttpResponse::internal_error("not running"))?;
        let store = self.share_store.read().clone();
        let auth = Self::auth_from_req(req);
        if store.shares().is_empty() {
            return Ok(RequestScope {
                root: inner_root,
                legacy: true,
                share_id: None,
                auth,
            });
        }
        let auth = auth.ok_or_else(HttpResponse::unauthorized)?;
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
        } else if let Some(by_root) = store
            .shares()
            .into_iter()
            .find(|s| PathBuf::from(&s.path) == inner_root)
        {
            by_root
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
            legacy: false,
            share_id: Some(chosen.id),
            auth: Some(auth),
        })
    }

    pub(crate) fn scope_is_owner_or_admin(&self, scope: &RequestScope) -> bool {
        if scope.legacy {
            return true;
        }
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
        if scope.legacy {
            return true;
        }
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
        if scope.legacy {
            return Role::Editor;
        }
        let (Some(auth), Some(id)) = (&scope.auth, &scope.share_id) else {
            return Role::None;
        };
        let store = self.share_store.read();
        match rp {
            Some(p) => store.role_at(auth, id, p),
            None => store.root_role(auth, id),
        }
    }

    pub(crate) fn check_read(
        &self,
        scope: &RequestScope,
        rp: Option<&RelPath>,
    ) -> Result<(), HttpResponse> {
        if scope.legacy {
            return Ok(());
        }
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
        if scope.legacy {
            return Ok(());
        }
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
            publishes: &["filebrowser.share_created", "filebrowser.share_accessed", "share.created", "share.deleted", "grant_added", "grant_revoked"],
        }
    }

    fn start(&self, ctx: AppContext) -> Result<(), CoreError> {
        let cfg: FileBrowserConfig = ctx.config.get().unwrap_or_default();
        *self.share_store.write() = Arc::clone(&ctx.shares);
        *self.bus.write() = Some(Arc::clone(&ctx.bus));
        *self.auth_service.write() = Some(Arc::clone(&ctx.auth_service));

        let root = if let Some(r) = cfg.root {
            PathBuf::from(r)
        } else if let Some(r) = &self.filesync_root {
            r.clone()
        } else if let Some(s) = ctx.shares.shares().first() {
            PathBuf::from(&s.path)
        } else {
            return Err(CoreError::Config(
                "filebrowser: no root configured. \
                 Set root in [apps.filebrowser], configure [apps.filesync], \
                 or define a [[shares]] entry."
                    .into(),
            ));
        };

        if bytehive_core::safefs::SafeRoot::open(&root).is_err() {
            std::fs::create_dir_all(&root).map_err(CoreError::Io)?;
        }
        // Reject symlink roots / non-directories up front (no symlinks ever).
        bytehive_core::safefs::SafeRoot::open(&root).map_err(CoreError::Io)?;

        let trash_manager =
            bytehive_core::TrashManager::new(root.clone(), self.filesync_trash_expiry_days);

        let scan_root = root.clone();
        *self.inner.write() = Some(Inner {
            root,
            max_upload_bytes: cfg.max_upload_mb * 1024 * 1024,
            allow_delete: cfg.allow_delete,
            trash_manager: trash_manager.clone(),
        });

        // Active background BFS: single full-tree scan at startup so `ls`
        // stays non-blocking (cache hits via `cached_dir_size_fast`).
        let scan_cache = Arc::clone(&self.dir_size_cache);
        let shutdown3 = ctx.shutdown.clone();
        std::thread::Builder::new()
            .name("filebrowser-dirsize-scan".into())
            .spawn(move || {
                let should_stop = || shutdown3.try_recv().is_ok();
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
            })
            .map_err(CoreError::Io)?;

        let shares_arc = Arc::clone(&self.shares);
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
                let now = crate::crypto::now_ms();
                shares_arc.write().retain(|_, s| !s.is_expired_at(now));
            })
            .map_err(CoreError::Io)?;

        if self
            .filesync_trash_expiry_days
            .map(|d| d > 0)
            .unwrap_or(false)
        {
            let tm = trash_manager.clone();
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
                    tm.purge_expired();
                })
                .map_err(CoreError::Io)?;
        }

        log::info!(
            "filebrowser started, root = {:?}",
            self.inner.read().as_ref().map(|i| &i.root)
        );
        Ok(())
    }

    fn stop(&self) {
        *self.inner.write() = None;
        log::info!("filebrowser stopped");
    }

    fn handle_http(&self, req: &HttpRequest) -> Option<HttpResponse> {
        let sub = req
            .path
            .strip_prefix("/api/filebrowser")
            .unwrap_or(&req.path);

        if req.path.starts_with("/apps/filebrowser") {
            return Some(HttpResponse::ok_html(FILEBROWSER_HTML));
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

        let has_shares = !self.share_store.read().shares().is_empty();
        let is_readonly = role == "readonly" && !has_shares;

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
mod coverage_branch_tests {
    use super::*;
    use bytehive_core::safefs::RelPath;
    use bytehive_core::shares::Role;
    use bytehive_core::users::{AuthContext, AuthMethod};

    fn ctx(username: &str, groups: &[&str]) -> AuthContext {
        AuthContext {
            username: username.into(),
            display_name: username.into(),
            groups: groups.iter().map(|g| g.to_string()).collect(),
            method: AuthMethod::Session,
        }
    }

    fn scope(legacy: bool, share_id: Option<&str>, auth: Option<AuthContext>) -> RequestScope {
        RequestScope {
            root: PathBuf::from("/tmp"),
            legacy,
            share_id: share_id.map(|s| s.to_string()),
            auth,
        }
    }

    #[test]
    fn scope_helper_edge_branches() {
        let app = FileBrowserApp::new(&FrameworkConfig::default());

        let legacy = scope(true, None, None);
        assert!(app.scope_is_owner_or_admin(&legacy));
        assert!(app.scope_can_access_share(&legacy));
        assert_eq!(app.scope_role(&legacy, None), Role::Editor);
        assert!(app.check_read(&legacy, None).is_ok());
        assert!(app.check_write(&legacy, None, true).is_ok());

        let no_auth = scope(false, Some("s1"), None);
        assert!(!app.scope_is_owner_or_admin(&no_auth));
        assert!(!app.scope_can_access_share(&no_auth));
        assert_eq!(app.scope_role(&no_auth, None), Role::None);
        assert_eq!(app.check_read(&no_auth, None).unwrap_err().status, 403);
        assert_eq!(app.check_write(&no_auth, None, false).unwrap_err().status, 403);

        let no_share = scope(false, None, Some(ctx("bob", &["user"])));
        assert!(!app.scope_is_owner_or_admin(&no_share));
        assert!(!app.scope_can_access_share(&no_share));
        assert_eq!(app.scope_role(&no_share, None), Role::None);

        let admin_scope = scope(false, Some("missing"), Some(ctx("admin", &["admin"])));
        assert!(app.scope_is_owner_or_admin(&admin_scope));
        assert!(app.scope_can_access_share(&admin_scope));

        // Real share store so the is_dir descendant check path runs.
        let cfg = FrameworkConfig {
            shares: vec![bytehive_core::ShareDef {
                id: "s1".into(),
                name: "S".into(),
                path: "/tmp/share".into(),
                owner: "owner".into(),
            }],
            grants: vec![bytehive_core::GrantDef {
                share_id: "s1".into(),
                principal_type: "user".into(),
                principal: "bob".into(),
                role: "viewer".into(),
                prefix: "".into(),
            }],
            ..Default::default()
        };
        let app = FileBrowserApp::new(&cfg);
        let admin_scope = scope(false, Some("s1"), Some(ctx("admin", &["admin", "user"])));
        let rp = RelPath::parse("dir").unwrap();
        assert!(app.check_write(&admin_scope, Some(&rp), true).is_ok());
        assert!(app
            .check_write(&scope(false, Some("s1"), Some(ctx("bob", &["user"]))), Some(&rp), false)
            .is_err());

        // publish_bus is a no-op without a bus.
        app.publish_bus("test.topic", serde_json::json!({"ok": true}));
        // Password failure window reset branch via direct map access.
        app.password_attempts.write().insert(
            "t".into(),
            PasswordAttempt {
                count: 5,
                window_start_ms: 0,
            },
        );
        assert!(app.password_attempt_allowed("t"));
        // on_message is a no-op.
        let msg = Arc::new(BusMessage {
            id: 1,
            source: "x".into(),
            topic: "y".into(),
            payload: serde_json::Value::Null,
            timestamp_ms: 0,
        });
        app.on_message(&msg);
    }
}
