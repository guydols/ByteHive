use crate::config::FileBrowserConfig;
use crate::crypto::now_ms;
use crate::fs_util::CachedDirSize;
use crate::http_util::query_param;
use crate::share::{
    revoke_links_under, token_prefix, transform_links_for_rename, PublicLink,
};
use bytehive_core::ratelimit::AttemptLimiter;
use bytehive_core::safefs::{RelPath, SafeRoot};
use bytehive_core::shares::{Role, ShareStore};
use bytehive_core::users::{AuthContext, AuthMethod, UserEntry, UserStore};
use bytehive_core::{
    App, AppContext, AppManifest, BusMessage, CoreError, FrameworkConfig, HttpRequest, HttpResponse,
    TrashManager,
};
use parking_lot::{Mutex, RwLock};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// Maximum failed password attempts per link token and client IP within the
/// window.
pub const SHARE_PASSWORD_MAX_ATTEMPTS: u32 = 5;
/// Password attempt window (15 minutes).
pub const SHARE_PASSWORD_WINDOW_MS: u64 = 15 * 60 * 1000;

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
    /// Brute-force limiter for public-link password attempts, keyed by
    /// `token|client_ip`.
    pub password_limiter: Arc<AttemptLimiter>,
    /// Persistence path for public links (`<config_dir>/filebrowser_links.json`).
    links_path: Arc<RwLock<Option<PathBuf>>>,
    /// Per-share/per-path locks serializing editor saves.
    pub(crate) write_locks: Arc<Mutex<HashMap<String, Arc<Mutex<()>>>>>,
    /// Per-share trash managers keyed by share id, with their root path.
    trash_managers: Arc<RwLock<HashMap<String, (PathBuf, Arc<TrashManager>)>>>,
    filesync_trash_expiry_days: Option<u64>,
}

const LABEL_CREATOR_PREFIX: &str = "label:";

pub(crate) struct CreatorResolution {
    pub username: String,
    pub display_name: String,
    pub groups: Vec<String>,
    pub user_id: Option<String>,
    pub legacy_bind: bool,
}

fn user_display_name(entry: &UserEntry) -> String {
    let name = entry.display_name.trim();
    if name.is_empty() {
        entry.username.clone()
    } else {
        name.to_string()
    }
}

fn default_admin_groups(username: &str) -> Vec<String> {
    if username == "admin" {
        vec!["admin".to_string(), "user".to_string()]
    } else {
        Vec::new()
    }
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
            password_limiter: Arc::new(AttemptLimiter::new(
                SHARE_PASSWORD_MAX_ATTEMPTS,
                SHARE_PASSWORD_WINDOW_MS,
            )),
            links_path: Arc::new(RwLock::new(None)),
            write_locks: Arc::new(Mutex::new(HashMap::new())),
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

    pub(crate) fn auth_service_snapshot(&self) -> Option<Arc<UserStore>> {
        self.auth_service.read().clone()
    }

    /// Stable creator id assigned to a new public link: the creator's user
    /// UUID, `label:<username>` for a non-user principal while user accounts
    /// exist, or empty on setups without a populated user store.
    pub(crate) fn creator_id_for_new_link(&self, username: &str) -> String {
        let Some(store) = self.auth_service_snapshot() else {
            return String::new();
        };
        if !store.has_users() {
            return String::new();
        }
        match store.user_id_for_username(username) {
            Some(id) => id,
            None => format!("{LABEL_CREATOR_PREFIX}{username}"),
        }
    }

    fn fallback_groups(us: Option<&Arc<UserStore>>, username: &str) -> Vec<String> {
        match us {
            Some(store) => store.groups_for_user(username),
            None => default_admin_groups(username),
        }
    }

    /// Resolve a link's creator identity against the current user store.
    /// Returns `None` when the identity no longer resolves (deleted user,
    /// missing legacy principal, or unknown stable id).
    pub(crate) fn resolve_link_creator(&self, link: &PublicLink) -> Option<CreatorResolution> {
        let us = self.auth_service_snapshot();
        let populated = us.as_ref().map(|u| u.has_users()).unwrap_or(false);
        let raw_id = link.created_user_id.trim();

        if populated {
            let store = us.as_ref()?;
            if let Some(label) = raw_id.strip_prefix(LABEL_CREATOR_PREFIX) {
                let username = label.trim();
                if username.is_empty() {
                    return None;
                }
                // A label identity is only valid while no real user owns the
                // username. Once a real user is created with the same name it
                // must not inherit this link's ownership or ACL identity.
                let creator = link.created_by.trim();
                if store.user_id_for_username(username).is_some()
                    || (!creator.is_empty() && store.user_id_for_username(creator).is_some())
                {
                    return None;
                }
                return Some(CreatorResolution {
                    username: username.to_string(),
                    display_name: username.to_string(),
                    groups: store.groups_for_user(username),
                    user_id: None,
                    legacy_bind: false,
                });
            }
            if raw_id.is_empty() {
                let username = link.created_by.trim();
                if username.is_empty() {
                    return None;
                }
                let uid = store.user_id_for_username(username)?;
                let user = store.find_user_by_id(&uid)?;
                let display_name = user_display_name(&user);
                let groups = store.groups_for_user(&user.username);
                return Some(CreatorResolution {
                    username: user.username,
                    display_name,
                    groups,
                    user_id: Some(user.id),
                    legacy_bind: true,
                });
            }
            let user = store.find_user_by_id(raw_id)?;
            let display_name = user_display_name(&user);
            let groups = store.groups_for_user(&user.username);
            return Some(CreatorResolution {
                username: user.username,
                display_name,
                groups,
                user_id: Some(user.id),
                legacy_bind: false,
            });
        }

        // User store absent or empty: dev/test compatibility fallback.
        if let Some(label) = raw_id.strip_prefix(LABEL_CREATOR_PREFIX) {
            let username = label.trim();
            if username.is_empty() {
                return None;
            }
            let groups = Self::fallback_groups(us.as_ref(), username);
            return Some(CreatorResolution {
                username: username.to_string(),
                display_name: username.to_string(),
                groups,
                user_id: None,
                legacy_bind: false,
            });
        }
        if raw_id.is_empty() {
            let username = link.created_by.trim();
            if username.is_empty() {
                return None;
            }
            let groups = Self::fallback_groups(us.as_ref(), username);
            return Some(CreatorResolution {
                username: username.to_string(),
                display_name: username.to_string(),
                groups,
                user_id: None,
                legacy_bind: false,
            });
        }
        // A stable UUID cannot be resolved without a populated user store.
        None
    }

    /// Stable-ID-aware creator match for actions keyed by a caller username.
    pub(crate) fn link_creator_matches_username(&self, link: &PublicLink, username: &str) -> bool {
        let raw_id = link.created_user_id.trim();
        if let Some(label) = raw_id.strip_prefix(LABEL_CREATOR_PREFIX) {
            let label_user = label.trim();
            if label_user.is_empty() || label_user != username {
                return false;
            }
            // Once a real user with the label's username (or created_by
            // username) exists, the label link is invalid and no longer owned
            // by that user.
            if let Some(store) = self.auth_service_snapshot() {
                if store.has_users()
                    && (store.user_id_for_username(label_user).is_some()
                        || store
                            .user_id_for_username(link.created_by.trim())
                            .is_some())
                {
                    return false;
                }
            }
            return true;
        }
        if !raw_id.is_empty() {
            let Some(store) = self.auth_service_snapshot() else {
                return false;
            };
            if !store.has_users() {
                return false;
            }
            return store.user_id_for_username(username).as_deref() == Some(raw_id);
        }
        link.created_by.trim() == username
    }

    fn reconcile_links_with_users(&self) {
        let Some(store) = self.auth_service_snapshot() else {
            return;
        };
        if !store.has_users() {
            return;
        }
        let snapshot = self.shares.read().clone();
        let mut tokens: Vec<String> = snapshot.keys().cloned().collect();
        tokens.sort();
        let mut next: HashMap<String, PublicLink> = HashMap::with_capacity(snapshot.len());
        let mut changed = false;
        for token in tokens {
            let Some(mut link) = snapshot.get(&token).cloned() else {
                continue;
            };
            let tp = crate::share::token_prefix(&token);
            let raw_id = link.created_user_id.trim().to_string();
            if raw_id.is_empty() {
                let username = link.created_by.trim();
                match store.user_id_for_username(username) {
                    Some(uid) => {
                        link.created_user_id = uid;
                        changed = true;
                        log::info!(
                            "filebrowser: startup link reconcile bound legacy creator token_prefix={} username={}",
                            tp,
                            username
                        );
                        next.insert(token, link);
                    }
                    None => {
                        changed = true;
                        log::info!(
                            "filebrowser: startup link reconcile removed link with unknown legacy creator token_prefix={} username={}",
                            tp,
                            username
                        );
                    }
                }
            } else if let Some(label_user) = raw_id.strip_prefix(LABEL_CREATOR_PREFIX) {
                let label_user = label_user.trim();
                let creator = link.created_by.trim();
                let shadowed = label_user.is_empty()
                    || store.user_id_for_username(label_user).is_some()
                    || (!creator.is_empty() && store.user_id_for_username(creator).is_some());
                if shadowed {
                    changed = true;
                    log::info!(
                        "filebrowser: startup link reconcile removed label link shadowed by real user token_prefix={} username={}",
                        tp,
                        label_user
                    );
                } else {
                    if link.created_user_id != raw_id {
                        link.created_user_id = raw_id;
                        changed = true;
                    }
                    next.insert(token, link);
                }
            } else if store.find_user_by_id(&raw_id).is_some() {
                if link.created_user_id != raw_id {
                    link.created_user_id = raw_id;
                    changed = true;
                }
                next.insert(token, link);
            } else {
                changed = true;
                log::info!(
                    "filebrowser: startup link reconcile removed link with missing creator id token_prefix={}",
                    tp
                );
            }
        }
        if !changed {
            return;
        }
        *self.shares.write() = next;
        let snapshot = self.shares.read().clone();
        if let Err(e) = self.persist_links(&snapshot) {
            log::error!(
                "filebrowser: failed to persist reconciled public links: {}",
                e
            );
            // Keep the reconciled in-memory state even when persistence fails.
        }
    }

    fn handle_core_user_deleted(&self, msg: &Arc<BusMessage>) {
        let user_id = msg
            .payload
            .get("user_id")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let username = msg
            .payload
            .get("username")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        if user_id.is_none() && username.is_none() {
            return;
        }
        let current = self.shares.read().clone();
        let mut next = HashMap::with_capacity(current.len());
        let mut removed: Vec<(String, PublicLink)> = Vec::new();
        for (token, link) in current {
            let raw_id = link.created_user_id.trim();
            let matches_id = user_id
                .as_deref()
                .map(|uid| !raw_id.is_empty() && raw_id == uid)
                .unwrap_or(false);
            let matches_legacy = raw_id.is_empty()
                && username
                    .as_deref()
                    .map(|uname| link.created_by.trim() == uname)
                    .unwrap_or(false);
            // Label identities for the deleted username are revoked too so a
            // later recreate cannot revive an old label link (or let it
            // reappear once the real user is gone).
            let matches_label = username
                .as_deref()
                .map(|uname| {
                    raw_id
                        .strip_prefix(LABEL_CREATOR_PREFIX)
                        .map(|label_user| label_user.trim() == uname)
                        .unwrap_or(false)
                })
                .unwrap_or(false);
            if matches_id || matches_legacy || matches_label {
                removed.push((token, link));
            } else {
                next.insert(token, link);
            }
        }
        if removed.is_empty() {
            return;
        }
        *self.shares.write() = next;
        for (token, link) in &removed {
            let tp = crate::share::token_prefix(token);
            self.audit(
                "security.share.revoked",
                json!({
                    "actor": "system",
                    "reason": "creator_deleted",
                    "token_prefix": tp,
                    "share_id": link.share_id,
                    "prefix": link.prefix,
                    "path": link.path,
                }),
                &format!(
                    "security.share.revoked actor=system reason=creator_deleted token_prefix={} share_id={} prefix={} path={}",
                    tp, link.share_id, link.prefix, link.path
                ),
            );
        }
        let snapshot = self.shares.read().clone();
        if let Err(e) = self.persist_links(&snapshot) {
            log::error!(
                "filebrowser: failed to persist public links after user deletion: {}",
                e
            );
        }
    }

    fn handle_core_user_created(&self, msg: &Arc<BusMessage>) {
        let username = msg
            .payload
            .get("username")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let Some(username) = username else {
            return;
        };
        let label_id = format!("{LABEL_CREATOR_PREFIX}{username}");
        let current = self.shares.read().clone();
        let mut next = HashMap::with_capacity(current.len());
        let mut removed: Vec<(String, PublicLink)> = Vec::new();
        for (token, link) in current {
            if link.created_user_id.trim() == label_id {
                removed.push((token, link));
            } else {
                next.insert(token, link);
            }
        }
        if removed.is_empty() {
            return;
        }
        *self.shares.write() = next;
        for (token, link) in &removed {
            let tp = crate::share::token_prefix(token);
            self.audit(
                "security.share.revoked",
                json!({
                    "actor": "system",
                    "reason": "label_creator_shadowed",
                    "token_prefix": tp,
                    "share_id": link.share_id,
                    "prefix": link.prefix,
                    "path": link.path,
                }),
                &format!(
                    "security.share.revoked actor=system reason=label_creator_shadowed token_prefix={} share_id={} prefix={} path={}",
                    tp, link.share_id, link.prefix, link.path
                ),
            );
        }
        let snapshot = self.shares.read().clone();
        if let Err(e) = self.persist_links(&snapshot) {
            log::error!(
                "filebrowser: failed to persist public links after user creation: {}",
                e
            );
        }
    }

    fn external_event_share_id(&self, payload: &Value) -> Option<String> {
        let share_id = payload
            .get("share_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "local")?
            .to_string();
        let store = self.share_store.read().clone();
        if store.get_share(&share_id).is_some() {
            Some(share_id)
        } else {
            None
        }
    }

    fn normalize_event_rel_path(raw: &str) -> Option<String> {
        let trimmed = raw.trim().trim_start_matches('/');
        if trimmed.is_empty() {
            return None;
        }
        let trimmed = trimmed.trim_end_matches('/');
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    }

    fn handle_external_delete_event(&self, msg: &Arc<BusMessage>) {
        let Some(share_id) = self.external_event_share_id(&msg.payload) else {
            return;
        };
        let mut raw_paths: Vec<String> = Vec::new();
        match msg.topic.as_str() {
            "filesync.file_deleted" => {
                if let Some(arr) = msg.payload.get("paths").and_then(|v| v.as_array()) {
                    for v in arr {
                        if let Some(s) = v.as_str() {
                            raw_paths.push(s.to_string());
                        }
                    }
                } else if let Some(s) = msg.payload.get("path").and_then(|v| v.as_str()) {
                    raw_paths.push(s.to_string());
                }
            }
            "notes.deleted" => {
                if let Some(s) = msg.payload.get("share_path").and_then(|v| v.as_str()) {
                    raw_paths.push(s.to_string());
                } else if let Some(s) = msg.payload.get("path").and_then(|v| v.as_str()) {
                    raw_paths.push(s.to_string());
                }
            }
            _ => return,
        }
        let paths: Vec<String> = raw_paths
            .iter()
            .filter_map(|p| Self::normalize_event_rel_path(p))
            .collect();
        if paths.is_empty() {
            return;
        }
        let (removed, snapshot) = {
            let mut guard = self.shares.write();
            let removed = revoke_links_under(&mut guard, &share_id, &paths);
            let snapshot = if removed.is_empty() {
                None
            } else {
                Some(guard.clone())
            };
            (removed, snapshot)
        };
        if removed.is_empty() {
            return;
        }
        if let Some(snapshot) = snapshot {
            if let Err(e) = self.persist_links(&snapshot) {
                log::error!(
                    "filebrowser: failed to persist public links after {} share_id={} paths={:?}: {}",
                    msg.topic,
                    share_id,
                    paths,
                    e
                );
            }
        }
        let prefixes: Vec<String> = removed
            .iter()
            .map(|link| token_prefix(&link.token))
            .collect();
        log::info!(
            target: "audit",
            "{} share_id={} paths={:?} revoked_links={} token_prefixes={:?}",
            msg.topic,
            share_id,
            paths,
            removed.len(),
            prefixes
        );
    }

    fn handle_external_rename_event(&self, msg: &Arc<BusMessage>) {
        let Some(share_id) = self.external_event_share_id(&msg.payload) else {
            return;
        };
        let (from_raw, to_raw) = match msg.topic.as_str() {
            "filesync.file_renamed" => (
                msg.payload.get("from").and_then(|v| v.as_str()),
                msg.payload.get("to").and_then(|v| v.as_str()),
            ),
            "notes.renamed" => (
                msg.payload
                    .get("old_share_path")
                    .and_then(|v| v.as_str()),
                msg.payload.get("share_path").and_then(|v| v.as_str()),
            ),
            _ => return,
        };
        let (Some(from_raw), Some(to_raw)) = (from_raw, to_raw) else {
            return;
        };
        let (Some(from), Some(to)) = (
            Self::normalize_event_rel_path(from_raw),
            Self::normalize_event_rel_path(to_raw),
        ) else {
            return;
        };
        let (changed, snapshot) = {
            let mut guard = self.shares.write();
            let changed = transform_links_for_rename(&mut guard, &share_id, &from, &to);
            let snapshot = if changed.is_empty() {
                None
            } else {
                Some(guard.clone())
            };
            (changed, snapshot)
        };
        if changed.is_empty() {
            return;
        }
        if let Some(snapshot) = snapshot {
            if let Err(e) = self.persist_links(&snapshot) {
                log::error!(
                    "filebrowser: failed to persist public links after {} share_id={} from={} to={}: {}",
                    msg.topic,
                    share_id,
                    from,
                    to,
                    e
                );
            }
        }
        let prefixes: Vec<String> = changed
            .iter()
            .map(|link| token_prefix(&link.token))
            .collect();
        log::info!(
            target: "audit",
            "{} share_id={} from={} to={} moved_links={} token_prefixes={:?}",
            msg.topic,
            share_id,
            from,
            to,
            changed.len(),
            prefixes
        );
    }

    /// Legacy links may have `prefix` empty or different from `path` (which
    /// is the path actually served). When `path` is a safe relative path,
    /// canonicalize both to the same normalized value. Unsafe paths are left
    /// untouched and fail closed at access/list time.
    fn canonicalize_legacy_link_paths(link: &mut PublicLink) -> bool {
        let raw_path = link.path.trim();
        if raw_path.is_empty() {
            return false;
        }
        let Ok(Some(rp)) = crate::fs_util::parse_rel(raw_path) else {
            return false;
        };
        let canonical = rp.to_string_lossy();
        let mut changed = false;
        if link.path != canonical {
            link.path = canonical.clone();
            changed = true;
        }
        if link.prefix != canonical {
            link.prefix = canonical;
            changed = true;
        }
        changed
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
        let mut canonicalized = false;
        for mut link in loaded {
            if link.is_expired_at(now) || link.share_id.trim().is_empty() {
                continue;
            }
            if Self::canonicalize_legacy_link_paths(&mut link) {
                canonicalized = true;
                log::info!(
                    "filebrowser: canonicalized legacy public link path/prefix token_prefix={} path={}",
                    token_prefix(&link.token),
                    link.path
                );
            }
            map.insert(link.token.clone(), link);
        }
        let changed = map.len() != before || canonicalized;
        *self.shares.write() = map;
        if changed {
            let guard = self.shares.read();
            if let Err(e) = persist_links_to(Some(some_path), &guard) {
                log::warn!(
                    "filebrowser: failed to persist migrated public links to {}: {}",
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
            subscriptions: &[
                "core.user.created",
                "core.user.deleted",
                "filesync.file_deleted",
                "filesync.file_renamed",
                "notes.deleted",
                "notes.renamed",
            ],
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
        self.reconcile_links_with_users();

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
                    stream: None,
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
            ("GET", "/shares") => Some(self.handle_list_shares(req)),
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

    fn on_message(&self, msg: &Arc<BusMessage>) {
        match msg.topic.as_str() {
            "core.user.created" => self.handle_core_user_created(msg),
            "core.user.deleted" => self.handle_core_user_deleted(msg),
            "filesync.file_deleted" | "notes.deleted" => {
                self.handle_external_delete_event(msg)
            }
            "filesync.file_renamed" | "notes.renamed" => {
                self.handle_external_rename_event(msg)
            }
            _ => {}
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/unit_test_app.rs"]
mod tests;
