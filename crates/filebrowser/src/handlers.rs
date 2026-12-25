use crate::app::{FileBrowserApp, RequestScope};
use crate::crypto::now_ms;
use crate::file_type::{is_text_file, monaco_language, sniff_is_text_bytes};
use crate::fs_util::{
    cache_key, cached_dir_size_fast, copy_rel, dir_size_cache_is_stale, invalidate_dir_cache,
    mime_for_file, open_safe_root, parse_rel, resolve_rel, scan_tree_into_cache,
    search_dir_filtered, zip_directory_filtered, zip_paths_filtered,
};
use crate::http_util::{
    form_param, header_value, query_param, share_error_page, share_error_page_status,
    share_password_page,
};
use crate::response::{file_response, mime_is_active, response_content_length};
use crate::share::{
    revoke_links_under, token_prefix, transform_links_for_rename, PublicLink,
};
use bytehive_core::http::{DispositionKind, CLIENT_IP_HEADER};
use bytehive_core::ratelimit::password_hash_slot;
use bytehive_core::safefs::{EntryKind, RelPath, SafeRoot};
use bytehive_core::shares::{Role, ShareError, ShareStore};
use bytehive_core::users::AuthContext;
use bytehive_core::{HttpRequest, HttpResponse, ShareDef};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use uuid::Uuid;

const EDITOR_MAX_READ_BYTES: u64 = 2 * 1024 * 1024;

struct ExistingEditorFile {
    hash: String,
    size: u64,
    is_binary: bool,
    content: Option<String>,
}

fn conflict_json(body: Value) -> HttpResponse {
    let mut resp = HttpResponse::conflict("conflict");
    resp.body = serde_json::to_vec(&body).unwrap_or_default();
    resp
}

fn share_err_response(e: ShareError) -> HttpResponse {
    match e {
        ShareError::NotFound(m) => HttpResponse::not_found(m),
        ShareError::Invalid(m) => HttpResponse::bad_request(m),
        ShareError::Conflict(m) => HttpResponse::conflict(m),
        ShareError::Io(m) | ShareError::Persist(m) => HttpResponse::internal_error(m),
    }
}

fn find_share(store: &ShareStore, sel: &str) -> Option<ShareDef> {
    store
        .get_share(sel)
        .or_else(|| store.share_by_name(sel))
}

fn can_manage_share(auth: &AuthContext, share: &ShareDef) -> bool {
    auth.is_admin() || share.owner == auth.username
}

struct LinkShareCtx {
    root: PathBuf,
    share_id: String,
    auth: AuthContext,
    store: Arc<ShareStore>,
}

impl FileBrowserApp {
    fn emit_file_op(
        &self,
        scope: &RequestScope,
        topic: &str,
        mut payload: Value,
        log_detail: &str,
    ) {
        let actor = self.scope_actor(scope);
        let share_id = self.scope_share_id(scope);
        if let Some(obj) = payload.as_object_mut() {
            obj.insert("actor".into(), json!(actor));
            obj.insert("share_id".into(), json!(share_id));
        }
        let line = format!(
            "{} actor={} share_id={} {}",
            topic, actor, share_id, log_detail
        );
        self.audit(topic, payload, &line);
    }

    pub(crate) fn path_lock_key(share_id: &str, rp: &RelPath) -> String {
        format!("{share_id}\0{}", rp.to_string_lossy())
    }

    /// Acquire the per-(share, path) write locks in deterministic sorted,
    /// deduplicated key order for the duration of `f`. The lock map mutex is
    /// never held while waiting on a path lock, and entries are cleaned up
    /// once no other waiter holds a reference.
    pub(crate) fn with_path_locks<F>(&self, keys: &[String], f: F) -> HttpResponse
    where
        F: FnOnce() -> HttpResponse,
    {
        let mut keys: Vec<String> = keys.to_vec();
        keys.sort();
        keys.dedup();
        if keys.is_empty() {
            return f();
        }
        let lock_arcs: Vec<Arc<parking_lot::Mutex<()>>> = {
            let mut map = self.write_locks.lock();
            keys.iter()
                .map(|k| {
                    Arc::clone(
                        map.entry(k.clone())
                            .or_insert_with(|| Arc::new(parking_lot::Mutex::new(()))),
                    )
                })
                .collect()
        };
        let guards: Vec<_> = lock_arcs.iter().map(|lock| lock.lock()).collect();
        let outcome = f();
        drop(guards);
        {
            let mut map = self.write_locks.lock();
            for (key, lock) in keys.iter().zip(lock_arcs.iter()) {
                let remove = map
                    .get(key)
                    .map(|entry| Arc::ptr_eq(entry, lock) && Arc::strong_count(entry) == 2)
                    .unwrap_or(false);
                if remove {
                    map.remove(key);
                }
            }
        }
        outcome
    }

    /// Resolve the share context for public-link creation. Public links always
    /// require an existing share definition and an explicit share selection.
    fn link_share_ctx(
        &self,
        req: &HttpRequest,
        body: &Value,
    ) -> Result<LinkShareCtx, HttpResponse> {
        if self.inner.read().is_none() {
            return Err(HttpResponse::internal_error("not running"));
        }
        let store = self.share_store.read().clone();
        if store.shares().is_empty() {
            return Err(HttpResponse::conflict("no shares configured"));
        }
        let auth = Self::auth_from_req(req).ok_or_else(HttpResponse::unauthorized)?;
        let sel = body
            .get("share")
            .or_else(|| body.get("share_id"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .or_else(|| query_param(&req.query, "share"))
            .or_else(|| query_param(&req.query, "share_id"))
            .or_else(|| req.headers.get("x-bytehive-share").cloned())
            .or_else(|| req.headers.get("share").cloned())
            .unwrap_or_default();
        let sel = sel.trim();
        if sel.is_empty() {
            return Err(HttpResponse::bad_request(
                "share required when shares are configured",
            ));
        }
        let share = find_share(&store, sel)
            .ok_or_else(|| HttpResponse::not_found("share not found"))?;
        let root = PathBuf::from(&share.path);
        Ok(LinkShareCtx {
            root,
            share_id: share.id,
            auth,
            store,
        })
    }

    pub fn handle_create_space(&self, req: &HttpRequest) -> HttpResponse {
        let auth = match Self::auth_from_req(req) {
            Some(a) => a,
            None => return HttpResponse::unauthorized(),
        };
        if !auth.is_admin() {
            return HttpResponse::forbidden();
        }
        let body: Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(_) => return HttpResponse::bad_request("expected JSON {name, path}"),
        };
        let name = match body.get("name").and_then(|v| v.as_str()) {
            Some(n) => n,
            None => return HttpResponse::bad_request("name required"),
        };
        let path = match body.get("path").and_then(|v| v.as_str()) {
            Some(p) => p,
            None => return HttpResponse::bad_request("path required"),
        };
        let adopt_id = body
            .get("adopt_id")
            .and_then(|v| v.as_str())
            .map(|s| s.trim())
            .filter(|s| !s.is_empty());
        let store = self.share_store.read().clone();
        let result = match adopt_id {
            Some(id) => store.adopt_share_named(id, name, Path::new(path), &auth.username),
            None => store.create_share(name, Path::new(path), &auth.username),
        };
        match result {
            Ok(share) => {
                self.audit(
                    "share.created",
                    json!({
                        "share_id": share.id,
                        "id": share.id,
                        "name": share.name,
                        "path": share.path,
                        "owner": share.owner,
                    }),
                    &format!(
                        "share.created actor={} share_id={} name={} path={} owner={}",
                        auth.username, share.id, share.name, share.path, share.owner
                    ),
                );
                HttpResponse::ok_json(json!({ "ok": true, "share": share }))
            }
            Err(e) => share_err_response(e),
        }
    }

    pub fn handle_adopt_space(&self, req: &HttpRequest, id: &str) -> HttpResponse {
        let auth = match Self::auth_from_req(req) {
            Some(a) => a,
            None => return HttpResponse::unauthorized(),
        };
        if !auth.is_admin() {
            return HttpResponse::forbidden();
        }
        let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        let store = self.share_store.read().clone();
        let path = body
            .get("path")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .or_else(|| query_param(&req.query, "path"))
            .or_else(|| store.get_share(id).map(|s| s.path))
            .unwrap_or_default();
        if path.is_empty() {
            return HttpResponse::bad_request("path required");
        }
        let result = match body.get("name").and_then(|v| v.as_str()) {
            Some(name) if !name.trim().is_empty() => {
                store.adopt_share_named(id, name, Path::new(&path), &auth.username)
            }
            _ => store.adopt_share(id, Path::new(&path)),
        };
        match result {
            Ok(share) => {
                self.audit(
                    "share.created",
                    json!({
                        "share_id": share.id,
                        "id": share.id,
                        "name": share.name,
                        "path": share.path,
                        "owner": share.owner,
                    }),
                    &format!(
                        "share.created actor={} share_id={} name={} path={} owner={}",
                        auth.username, share.id, share.name, share.path, share.owner
                    ),
                );
                HttpResponse::ok_json(json!({ "ok": true, "share": share }))
            }
            Err(e) => share_err_response(e),
        }
    }

    pub fn handle_delete_space(&self, req: &HttpRequest, id: &str) -> HttpResponse {
        let auth = match Self::auth_from_req(req) {
            Some(a) => a,
            None => return HttpResponse::unauthorized(),
        };
        let store = self.share_store.read().clone();
        let Some(share) = store.get_share(id).or_else(|| store.share_by_name(id)) else {
            return HttpResponse::not_found("share not found");
        };
        if !can_manage_share(&auth, &share) {
            return HttpResponse::forbidden();
        }
        match store.delete_share(&share.id) {
            Ok(removed) => {
                self.forget_trash_manager(&removed.id);
                let (pruned_links, prune_error) = self.prune_links_for_share(&removed.id);
                if let Some(e) = prune_error {
                    return HttpResponse::internal_error(format!(
                        "share deleted but failed to persist public link pruning: {e}"
                    ));
                }
                self.audit(
                    "share.deleted",
                    json!({
                        "share_id": removed.id,
                        "id": removed.id,
                        "name": removed.name,
                        "pruned_links": pruned_links,
                    }),
                    &format!(
                        "share.deleted actor={} share_id={} name={} path={} pruned_links={}",
                        auth.username, removed.id, removed.name, removed.path, pruned_links
                    ),
                );
                HttpResponse::ok_json(json!({ "ok": true, "share": removed }))
            }
            Err(e) => share_err_response(e),
        }
    }

    pub fn handle_spaces_defs(&self, req: &HttpRequest) -> HttpResponse {
        let auth = match Self::auth_from_req(req) {
            Some(a) => a,
            None => return HttpResponse::unauthorized(),
        };
        let store = self.share_store.read().clone();
        let mut out = Vec::new();
        for share in store.shares() {
            let is_owner = share.owner == auth.username;
            let regions = if auth.is_admin() || is_owner {
                vec![(String::new(), Role::Editor)]
            } else {
                store.regions_for(&auth, &share.id)
            };
            if !auth.is_admin() && !is_owner && !regions.iter().any(|(_, r)| r.can_read()) {
                continue;
            }
            let top_role = regions
                .iter()
                .map(|(_, r)| *r)
                .max()
                .unwrap_or(Role::None);
            let regions_json: Vec<Value> = regions
                .iter()
                .map(|(prefix, role)| {
                    json!({ "prefix": prefix, "role": role.as_str() })
                })
                .collect();
            out.push(json!({
                "id": share.id,
                "share_id": share.id,
                "name": share.name,
                "path": share.path,
                "owner": share.owner,
                "role": top_role.as_str(),
                "regions": regions_json,
            }));
        }
        HttpResponse::ok_json(json!({ "shares": out }))
    }

    pub fn handle_list_space_grants(&self, req: &HttpRequest) -> HttpResponse {
        let auth = match Self::auth_from_req(req) {
            Some(a) => a,
            None => return HttpResponse::unauthorized(),
        };
        let share_id = match query_param(&req.query, "share_id")
            .filter(|s| !s.trim().is_empty())
        {
            Some(s) => s,
            None => return HttpResponse::bad_request("share_id required"),
        };
        let store = self.share_store.read().clone();
        let share = match find_share(&store, &share_id) {
            Some(s) => s,
            None => return HttpResponse::not_found("share not found"),
        };
        if !can_manage_share(&auth, &share) {
            return HttpResponse::forbidden();
        }
        HttpResponse::ok_json(json!({
            "share_id": share.id,
            "grants": store.grants_for_share(&share.id),
        }))
    }

    pub fn handle_add_space_grant(&self, req: &HttpRequest) -> HttpResponse {
        let auth = match Self::auth_from_req(req) {
            Some(a) => a,
            None => return HttpResponse::unauthorized(),
        };
        let body: Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(_) => {
                return HttpResponse::bad_request(
                    "expected JSON {share_id, principal_type, principal, role, prefix}",
                )
            }
        };
        let share_id = match body.get("share_id").and_then(|v| v.as_str()) {
            Some(s) => s,
            None => return HttpResponse::bad_request("share_id required"),
        };
        let pt = match body.get("principal_type").and_then(|v| v.as_str()) {
            Some(s) => s,
            None => return HttpResponse::bad_request("principal_type required"),
        };
        let principal = match body.get("principal").and_then(|v| v.as_str()) {
            Some(s) => s,
            None => return HttpResponse::bad_request("principal required"),
        };
        let role_str = match body.get("role").and_then(|v| v.as_str()) {
            Some(s) => s,
            None => return HttpResponse::bad_request("role required"),
        };
        let role: Role = match role_str.parse() {
            Ok(r) => r,
            Err(e) => return HttpResponse::bad_request(e),
        };
        let prefix = body.get("prefix").and_then(|v| v.as_str()).unwrap_or("");
        let store = self.share_store.read().clone();
        let share = match find_share(&store, share_id) {
            Some(s) => s,
            None => return HttpResponse::not_found("share not found"),
        };
        if !can_manage_share(&auth, &share) {
            return HttpResponse::forbidden();
        }
        match store.add_grant(&share.id, pt, principal, role, prefix) {
            Ok(grant) => {
                self.publish_bus(
                    "grant_added",
                    json!({
                        "share_id": share.id,
                        "principal_type": grant.principal_type,
                        "principal": grant.principal,
                        "role": grant.role,
                        "prefix": grant.prefix,
                    }),
                );
                log::info!(
                    target: "audit",
                    "grant_added actor={} share_id={} principal_type={} principal={} role={} prefix={}",
                    auth.username,
                    share.id,
                    grant.principal_type,
                    grant.principal,
                    grant.role,
                    grant.prefix
                );
                HttpResponse::ok_json(json!({ "ok": true, "grant": grant }))
            }
            Err(e) => share_err_response(e),
        }
    }

    pub fn handle_remove_space_grant(&self, req: &HttpRequest) -> HttpResponse {
        let auth = match Self::auth_from_req(req) {
            Some(a) => a,
            None => return HttpResponse::unauthorized(),
        };
        let body: Value = serde_json::from_slice(&req.body).unwrap_or(Value::Null);
        let get = |key: &str| -> String {
            query_param(&req.query, key)
                .or_else(|| body.get(key).and_then(|v| v.as_str()).map(|s| s.to_string()))
                .unwrap_or_default()
        };
        let share_id = get("share_id");
        if share_id.trim().is_empty() {
            return HttpResponse::bad_request("share_id required");
        }
        let principal_type = get("principal_type");
        let principal = get("principal");
        let prefix = get("prefix");
        let store = self.share_store.read().clone();
        let share = match find_share(&store, &share_id) {
            Some(s) => s,
            None => return HttpResponse::not_found("share not found"),
        };
        if !can_manage_share(&auth, &share) {
            return HttpResponse::forbidden();
        }
        match store.remove_grant(&share.id, &principal_type, &principal, &prefix) {
            Ok(removed) => {
                self.publish_bus(
                    "grant_revoked",
                    json!({
                        "share_id": share.id,
                        "principal_type": removed.principal_type,
                        "principal": removed.principal,
                        "role": removed.role,
                        "prefix": removed.prefix,
                    }),
                );
                log::info!(
                    target: "audit",
                    "grant_revoked actor={} share_id={} principal_type={} principal={} role={} prefix={}",
                    auth.username,
                    share.id,
                    removed.principal_type,
                    removed.principal,
                    removed.role,
                    removed.prefix
                );
                HttpResponse::ok_json(json!({ "ok": true, "grant": removed }))
            }
            Err(e) => share_err_response(e),
        }
    }

    pub fn handle_principals(&self, req: &HttpRequest) -> HttpResponse {
        let Some(auth) = Self::auth_from_req(req) else {
            return HttpResponse::unauthorized();
        };
        let allowed = auth.is_admin()
            || self
                .share_store
                .read()
                .shares()
                .iter()
                .any(|s| s.owner == auth.username);
        if !allowed {
            return HttpResponse::forbidden();
        }
        let (users, groups) = match self.auth_service.read().as_ref() {
            Some(store) => (
                store
                    .list_users()
                    .into_iter()
                    .map(|u| json!({"username": u.username, "display_name": u.display_name}))
                    .collect::<Vec<_>>(),
                store
                    .list_groups()
                    .into_iter()
                    .map(|g| json!({"name": g.name, "description": g.description}))
                    .collect::<Vec<_>>(),
            ),
            None => (Vec::new(), Vec::new()),
        };
        HttpResponse::ok_json(json!({ "users": users, "groups": groups }))
    }
}

/// Read up to 8 KiB through SafeRoot and sniff for text.
fn sniff_safe(safe: &SafeRoot, rp: &RelPath) -> bool {
    use std::io::Read;
    let Ok(file) = safe.open_read(rp) else {
        return false;
    };
    let mut buf = Vec::new();
    let _ = file.take(8 * 1024).read_to_end(&mut buf);
    sniff_is_text_bytes(&buf)
}

fn valid_upload_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name != ".bh_filesync"
        && !name.contains('/')
        && !name.contains('\0')
}

fn join_child(base: Option<&RelPath>, name: &str) -> Option<RelPath> {
    let mut parts: Vec<std::ffi::OsString> = Vec::new();
    if let Some(b) = base {
        for c in b.as_path().components() {
            if let std::path::Component::Normal(p) = c {
                parts.push(p.to_os_string());
            }
        }
    }
    if !valid_upload_name(name) {
        return None;
    }
    parts.push(std::ffi::OsString::from(name));
    RelPath::from_os(parts).ok()
}

fn copy_entry_rel(safe: &SafeRoot, from: &RelPath, to: &RelPath) -> Result<(), String> {
    let meta = safe
        .metadata(from)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "not found".to_string())?;
    if meta.is_dir() {
        copy_rel(safe, from, to)
    } else {
        if let Some(parent) = to.parent() {
            safe.create_dir_all(&parent).map_err(|e| e.to_string())?;
        }
        safe.copy_file_atomic(from, to)
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

impl FileBrowserApp {
    pub fn handle_status(&self) -> HttpResponse {
        let guard = self.inner.read();
        match guard.as_ref() {
            None => HttpResponse::internal_error("not running"),
            Some(inner) => {
                let root = self
                    .share_store
                    .read()
                    .shares()
                    .first()
                    .map(|s| s.path.clone())
                    .unwrap_or_default();
                let share_count = self
                    .shares
                    .read()
                    .values()
                    .filter(|s| !s.is_expired())
                    .count();
                HttpResponse::ok_json(json!({
                    "root":          root,
                    "share_count":   share_count,
                    "max_upload_mb": inner.max_upload_bytes / (1024 * 1024),
                    "allow_delete":  inner.allow_delete,
                }))
            }
        }
    }

    pub fn handle_ls(&self, req: &HttpRequest) -> HttpResponse {
        let scope = match self.resolve_scope(req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let root = scope.root.clone();

        let rel = query_param(&req.query, "path").unwrap_or_default();
        let safe = match open_safe_root(&root) {
            Ok(s) => s,
            Err(e) => return HttpResponse::bad_request(e),
        };
        let dir_rp = match resolve_rel(&safe, &rel) {
            Ok(p) => p,
            Err(e) => return HttpResponse::bad_request(e),
        };
        if let Some(rp) = &dir_rp {
            match safe.metadata(rp) {
                Ok(Some(m)) if m.is_dir() => {}
                Ok(_) => return HttpResponse::bad_request(format!("not a directory: {rel}")),
                Err(e) => return HttpResponse::internal_error(e.to_string()),
            }
            if let Err(resp) = self.check_read(&scope, Some(rp)) {
                return resp;
            }
        } else if !self.scope_can_access_share(&scope) {
            return HttpResponse::forbidden();
        }

        let mut entries: Vec<Value> = Vec::with_capacity(32);
        // Non-blocking dir sizes: fast cache-hit path only (fingerprint +
        // read-lock, no walk, no write). Hits are served regardless of entry
        // age — a fingerprint-matching entry never reports `size_pending`,
        // even when older than DIR_SIZE_CACHE_TTL. TTL-expired hits are
        // served stale immediately and queued for background refresh below;
        // genuine misses report zeros with `size_pending: true` for the
        // frontend poll loop. A detached thread fills the missing subtrees
        // and refreshes stale ones via `scan_tree_into_cache` without
        // stalling this response.
        // Compat: `size` is the recursive total for dirs (old clients show
        // `size`; new clients prefer `total_size` + `file_count`).
        let mut pending_fill: Vec<PathBuf> = Vec::new();
        let mut stale_refresh: Vec<PathBuf> = Vec::new();
        let listing = match &dir_rp {
            Some(rp) => safe.read_dir(rp),
            None => safe.read_dir_root(),
        };
        match listing {
            Err(e) => return HttpResponse::internal_error(e.to_string()),
            Ok(rd) => {
                for entry in rd {
                    let name = entry.name.to_string_lossy().to_string();
                    // Hide internal sync dir and symlinks from listings.
                    if name == ".bh_filesync" || entry.kind == EntryKind::Symlink {
                        continue;
                    }
                    let Some(child_rp) = join_child(dir_rp.as_ref(), &name) else {
                        continue;
                    };
                    if !self.scope_role(&scope, Some(&child_rp)).can_read() {
                        continue;
                    }
                    let meta = safe.metadata(&child_rp).ok().flatten();
                    let is_dir = entry.kind == EntryKind::Dir;
                    let mtime = meta
                        .as_ref()
                        .map(|m| m.mtime_s.max(0) as u64)
                        .unwrap_or(0);
                    let path = if rel.is_empty() {
                        name.clone()
                    } else {
                        format!("{rel}/{name}")
                    };
                    let (size, total_size, file_count, size_pending) = if is_dir {
                        let abs_child = safe.abs_path(&child_rp);
                        match cached_dir_size_fast(&abs_child, &self.dir_size_cache) {
                            Some((bytes, count)) => {
                                if dir_size_cache_is_stale(&abs_child, &self.dir_size_cache) {
                                    stale_refresh.push(abs_child);
                                }
                                (bytes, bytes, count, false)
                            }
                            None => {
                                pending_fill.push(abs_child);
                                (0, 0, 0, true)
                            }
                        }
                    } else {
                        let s = meta.as_ref().map(|m| m.size).unwrap_or(0);
                        (s, s, 1, false)
                    };
                    entries.push(json!({
                        "name":       name,
                        "path":       path,
                        "is_dir":     is_dir,
                        "size":       size,
                        "total_size": total_size,
                        "file_count": file_count,
                        "size_pending": size_pending,
                        "mtime":      mtime,
                        "ext":        crate::fs_util::extension(&name),
                    }));
                }
            }
        }

        // On-demand fill + stale refresh: one detached thread per `ls`
        // handles every miss plus every TTL-expired hit. No truncate cap —
        // the thread processes entries sequentially with a debounced
        // re-check (a concurrent fill or fresh scan hit skips the work), so
        // large listings (~10k folders, already warm from the startup scan)
        // complete without forcing revisits into `size_pending`.
        // Keys stay consistent: `abs.join(name)` here equals the
        // `read_dir` `entry.path()` keys written by `scan_tree_into_cache`
        // (both non-canonical `root.join(rel)`), so fills always land on the
        // lookup key.
        if !pending_fill.is_empty() || !stale_refresh.is_empty() {
            let cache = Arc::clone(&self.dir_size_cache);
            std::thread::Builder::new()
                .name("filebrowser-dirsize-fill".into())
                .spawn(move || {
                    for p in pending_fill {
                        if cached_dir_size_fast(&p, &cache).is_some() {
                            continue;
                        }
                        scan_tree_into_cache(&p, &cache, None);
                    }
                    for p in stale_refresh {
                        // Already refreshed concurrently, or evicted (miss
                        // handled on next ls) — skip the rescan.
                        if !dir_size_cache_is_stale(&p, &cache) {
                            continue;
                        }
                        if cached_dir_size_fast(&p, &cache).is_none() {
                            continue;
                        }
                        scan_tree_into_cache(&p, &cache, None);
                    }
                })
                .ok();
        }

        entries.sort_by(|a, b| {
            let ad = a["is_dir"].as_bool().unwrap_or(false);
            let bd = b["is_dir"].as_bool().unwrap_or(false);
            bd.cmp(&ad).then_with(|| {
                a["name"]
                    .as_str()
                    .unwrap_or("")
                    .cmp(b["name"].as_str().unwrap_or(""))
            })
        });

        HttpResponse::ok_json(json!({ "path": rel, "entries": entries }))
    }

    pub fn handle_download(&self, req: &HttpRequest) -> HttpResponse {
        let scope = match self.resolve_scope(req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let root = scope.root.clone();

        let rel = match query_param(&req.query, "path") {
            Some(p) => p,
            None => return HttpResponse::bad_request("path required"),
        };

        let safe = match open_safe_root(&root) {
            Ok(s) => s,
            Err(e) => return HttpResponse::bad_request(e),
        };
        let rp = match resolve_rel(&safe, &rel) {
            Ok(Some(rp)) => rp,
            Ok(None) => {
                if let Err(resp) = self.check_read(&scope, None) {
                    return resp;
                }
                let abs = safe.path().to_path_buf();
                let zip_root = root.clone();
                let this = self;
                let sc = &scope;
                let resp = zip_directory_filtered(&abs, &rel, &zip_root, &|p| {
                    RelPath::new(p)
                        .map(|rp| this.scope_role(sc, Some(&rp)).can_read())
                        .unwrap_or(false)
                });
                if resp.status == 200 {
                    let path = if rel.is_empty() { "/".to_string() } else { rel.clone() };
                    this.emit_file_op(
                        sc,
                        "filebrowser.download",
                        json!({"path": path}),
                        &format!("path={path} kind=zip"),
                    );
                }
                return resp;
            }
            Err(e) => return HttpResponse::bad_request(e),
        };
        if let Err(resp) = self.check_read(&scope, Some(&rp)) {
            return resp;
        }
        let meta = match safe.metadata(&rp) {
            Ok(Some(m)) => m,
            Ok(None) => {
                return HttpResponse::internal_error(format!("not found: {rel}"));
            }
            Err(e) => return HttpResponse::internal_error(e.to_string()),
        };

        if meta.is_dir() {
            log::info!("handle_download zip dir start path={rel}");
            let start = std::time::Instant::now();
            let abs = safe.abs_path(&rp);
            let zip_root = root.clone();
            let this = self;
            let sc = &scope;
            let resp = zip_directory_filtered(&abs, &rel, &zip_root, &|p| {
                RelPath::new(p)
                    .map(|rp| this.scope_role(sc, Some(&rp)).can_read())
                    .unwrap_or(false)
            });
            log::info!(
                "handle_download zip dir done path={rel} status={} bytes_out={} elapsed_ms={}",
                resp.status,
                response_content_length(&resp).unwrap_or(0),
                start.elapsed().as_millis()
            );
            if resp.status >= 500 {
                log::error!(
                    "handle_download zip dir failed path={rel} status={} body={}",
                    resp.status,
                    String::from_utf8_lossy(&resp.body)
                );
            }
            if resp.status == 200 {
                self.emit_file_op(
                    &scope,
                    "filebrowser.download",
                    json!({"path": rel}),
                    &format!("path={rel} kind=zip"),
                );
            }
            return resp;
        }

        log::info!("handle_download file start path={rel}");
        let start = std::time::Instant::now();
        let ct = mime_for_file(&rel);
        let name = rp.file_name().to_string_lossy().to_string();
        let range_header = header_value(&req.headers, "range").map(|s| s.to_string());
        let resp = file_response(
            &safe,
            &rp,
            ct,
            DispositionKind::Attachment,
            &name,
            range_header.as_deref(),
            &HashMap::new(),
        );
        if resp.status >= 500 {
            log::error!(
                "handle_download file failed path={rel} status={} elapsed_ms={}",
                resp.status,
                start.elapsed().as_millis()
            );
        } else {
            log::info!(
                "handle_download file done path={rel} status={} bytes={} elapsed_ms={}",
                resp.status,
                response_content_length(&resp).unwrap_or(0),
                start.elapsed().as_millis()
            );
            if resp.status == 200 || resp.status == 206 {
                self.emit_file_op(
                    &scope,
                    "filebrowser.download",
                    json!({"path": rel}),
                    &format!("path={rel} bytes={}", meta.size),
                );
            }
        }
        resp
    }

    pub fn handle_upload(&self, req: &HttpRequest) -> HttpResponse {
        let scope = match self.resolve_scope(req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let (max_upload_bytes, allow_delete) = match self.inner.read().as_ref() {
            Some(i) => (i.max_upload_bytes, i.allow_delete),
            None => return HttpResponse::internal_error("not running"),
        };

        if req.body.len() as u64 > max_upload_bytes {
            return HttpResponse::bad_request(format!(
                "file exceeds limit of {} MB",
                max_upload_bytes / (1024 * 1024)
            ));
        }

        let dir = query_param(&req.query, "dir").unwrap_or_default();
        let name = match query_param(&req.query, "name") {
            Some(n) => n,
            None => return HttpResponse::bad_request("name required"),
        };

        if !valid_upload_name(&name) {
            return HttpResponse::bad_request("invalid filename");
        }

        let safe = match open_safe_root(&scope.root) {
            Ok(s) => s,
            Err(e) => return HttpResponse::bad_request(e),
        };
        let target_dir = match resolve_rel(&safe, &dir) {
            Ok(p) => p,
            Err(e) => return HttpResponse::bad_request(e),
        };
        let Some(dest_rp) = join_child(target_dir.as_ref(), &name) else {
            return HttpResponse::bad_request("invalid filename");
        };
        let share_id = self.scope_share_id(&scope);
        let lock_key = Self::path_lock_key(&share_id, &dest_rp);
        self.with_path_locks(&[lock_key], || {
            if let Err(resp) = self.check_write(&scope, target_dir.as_ref(), false) {
                return resp;
            }
            if let Err(resp) = self.check_write(&scope, Some(&dest_rp), false) {
                return resp;
            }

            if let Some(rp) = &target_dir {
                match safe.metadata(rp) {
                    Ok(Some(m)) if m.is_dir() => {}
                    Ok(None) => {
                        if let Err(e) = safe.create_dir_all(rp) {
                            return HttpResponse::internal_error(e.to_string());
                        }
                    }
                    Ok(Some(_)) => {
                        return HttpResponse::internal_error("target is not a directory")
                    }
                    Err(e) => return HttpResponse::internal_error(e.to_string()),
                }
            }

            match safe.kind(&dest_rp) {
                Ok(Some(EntryKind::Symlink)) => {
                    return HttpResponse::bad_request("not found");
                }
                Ok(Some(EntryKind::Dir)) => {
                    return HttpResponse::conflict("destination is a directory");
                }
                Ok(Some(EntryKind::File)) => {
                    if !allow_delete {
                        return HttpResponse::conflict(
                            "file already exists and overwrite is disabled",
                        );
                    }
                    let Some(trash_manager) =
                        self.trash_manager_for_share(&share_id, &scope.root)
                    else {
                        return HttpResponse::internal_error("not running");
                    };
                    let rel_path = dest_rp.as_path().to_path_buf();
                    if let Err(e) = trash_manager.move_to_trash_rel(&rel_path, "filebrowser") {
                        return HttpResponse::internal_error(e);
                    }
                }
                Ok(Some(_)) => {
                    return HttpResponse::conflict("destination already exists");
                }
                Ok(None) => {}
                Err(e) => return HttpResponse::internal_error(e.to_string()),
            }
            let dest = safe.abs_path(&dest_rp);
            match safe.write_atomic_noreplace(&dest_rp, &req.body) {
                Ok(()) => {
                    // New/overwritten file changes this dir and all ancestors.
                    invalidate_dir_cache(&self.dir_size_cache, &dest);
                    let path = if dir.is_empty() {
                        name.clone()
                    } else {
                        format!("{dir}/{name}")
                    };
                    self.emit_file_op(
                        &scope,
                        "filebrowser.upload",
                        json!({"path": path}),
                        &format!("path={path} size={}", req.body.len()),
                    );
                    HttpResponse::ok_json(json!({
                        "ok": true,
                        "path": path,
                        "size": req.body.len(),
                    }))
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    HttpResponse::conflict("destination already exists")
                }
                Err(e) => HttpResponse::internal_error(e.to_string()),
            }
        })
    }

    pub fn handle_mkdir(&self, req: &HttpRequest) -> HttpResponse {
        let scope = match self.resolve_scope(req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let root = scope.root.clone();

        let body: Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(_) => return HttpResponse::bad_request("expected JSON {path}"),
        };

        let rel = match body["path"].as_str() {
            Some(p) => p.to_string(),
            None => return HttpResponse::bad_request("path required"),
        };

        let safe = match open_safe_root(&root) {
            Ok(s) => s,
            Err(e) => return HttpResponse::bad_request(e),
        };
        let rp = match resolve_rel(&safe, &rel) {
            Ok(Some(rp)) => rp,
            Ok(None) => {
                if let Err(resp) = self.check_write(&scope, None, false) {
                    return resp;
                }
                return HttpResponse::ok_json(json!({"ok": true, "path": rel}));
            }
            Err(e) => return HttpResponse::bad_request(e),
        };
        if let Err(resp) = self.check_write(&scope, Some(&rp), true) {
            return resp;
        }

        match safe.create_dir_all(&rp) {
            Ok(()) => {
                // New dir changes parent + ancestors; purge both the new
                // path (stale/empty entry, if any) and its parent chain.
                let abs = safe.abs_path(&rp);
                invalidate_dir_cache(&self.dir_size_cache, &abs);
                let parent = match rp.parent() {
                    Some(p) => safe.abs_path(&p),
                    None => safe.path().to_path_buf(),
                };
                invalidate_dir_cache(&self.dir_size_cache, &parent);
                self.emit_file_op(
                    &scope,
                    "filebrowser.mkdir",
                    json!({"path": rel}),
                    &format!("path={rel}"),
                );
                HttpResponse::ok_json(json!({"ok": true, "path": rel}))
            }
            Err(e) => HttpResponse::internal_error(e.to_string()),
        }
    }

    /// Revoke links and grants after files have already been moved to trash.
    /// In-memory link revocation is fail-closed even if persistence fails;
    /// every persistence failure is returned so callers can report 500 rather
    /// than claiming the delete fully succeeded.
    fn revoke_links_for_deleted_paths(
        &self,
        share_id: &str,
        deleted_norms: &[String],
    ) -> (usize, usize, Vec<String>) {
        if deleted_norms.is_empty() {
            return (0, 0, Vec::new());
        }
        let mut errors: Vec<String> = Vec::new();
        let (removed_links, snapshot) = {
            let mut guard = self.shares.write();
            let removed = revoke_links_under(&mut guard, share_id, deleted_norms);
            let snapshot = if removed.is_empty() {
                None
            } else {
                Some(guard.clone())
            };
            (removed.len(), snapshot)
        };
        if let Some(snapshot) = snapshot {
            if let Err(e) = self.persist_links(&snapshot) {
                log::error!(
                    "filebrowser: failed to persist public links after delete share_id={} paths={:?}: {}",
                    share_id,
                    deleted_norms,
                    e
                );
                errors.push(format!("failed to persist public link revocation: {e}"));
            }
        }
        let revoked_grants = match self
            .share_store
            .read()
            .clone()
            .revoke_prefixes(share_id, deleted_norms)
        {
            Ok(n) => n,
            Err(e) => {
                log::error!(
                    "filebrowser: failed to revoke ACL grants after delete share_id={} paths={:?}: {}",
                    share_id,
                    deleted_norms,
                    e
                );
                errors.push(format!("failed to revoke ACL grants: {e}"));
                0
            }
        };
        (removed_links, revoked_grants, errors)
    }

    fn prune_links_for_share(&self, share_id: &str) -> (usize, Option<String>) {
        let (removed, snapshot) = {
            let mut guard = self.shares.write();
            let before = guard.len();
            guard.retain(|_, link| link.share_id != share_id);
            let removed = before - guard.len();
            let snapshot = if removed > 0 {
                Some(guard.clone())
            } else {
                None
            };
            (removed, snapshot)
        };
        let mut error = None;
        if let Some(snapshot) = snapshot {
            if let Err(e) = self.persist_links(&snapshot) {
                log::error!(
                    "filebrowser: failed to persist public links after share deletion share_id={}: {}",
                    share_id,
                    e
                );
                error = Some(e);
            }
        }
        (removed, error)
    }

    fn rollback_fs_rename(
        safe: &SafeRoot,
        rp_from: &RelPath,
        rp_to: &RelPath,
        from_norm: &str,
        to_norm: &str,
    ) {
        if let Err(e) = safe.rename_noreplace(rp_to, rp_from) {
            log::error!(
                "CRITICAL filebrowser: failed to roll back filesystem rename from={} to={}: {}",
                from_norm,
                to_norm,
                e
            );
        }
    }

    pub fn handle_delete(&self, req: &HttpRequest) -> HttpResponse {
        let scope = match self.resolve_scope(req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let allow_delete = match self.inner.read().as_ref() {
            Some(inner) => inner.allow_delete,
            None => return HttpResponse::internal_error("not running"),
        };

        if !allow_delete {
            return HttpResponse::unauthorized();
        }

        let rel = match query_param(&req.query, "path") {
            Some(p) => p,
            None => return HttpResponse::bad_request("path required"),
        };

        let safe = match open_safe_root(&scope.root) {
            Ok(s) => s,
            Err(e) => return HttpResponse::bad_request(e),
        };
        let rp = match resolve_rel(&safe, &rel) {
            Ok(Some(rp)) => rp,
            Ok(None) => return HttpResponse::bad_request("cannot delete root"),
            Err(e) => return HttpResponse::bad_request(e),
        };
        let is_dir = matches!(safe.kind(&rp), Ok(Some(EntryKind::Dir)));
        let share_id = self.scope_share_id(&scope);
        let Some(trash_manager) = self.trash_manager_for_share(&share_id, &scope.root) else {
            return HttpResponse::internal_error("not running");
        };
        let lock_key = Self::path_lock_key(&share_id, &rp);
        self.with_path_locks(&[lock_key], || {
            if let Err(resp) = self.check_write(&scope, Some(&rp), is_dir) {
                return resp;
            }
            let rel_path = rp.as_path().to_path_buf();
            if let Err(e) = trash_manager.move_to_trash_rel(&rel_path, "filebrowser") {
                return HttpResponse::internal_error(e);
            }
            let deleted_norms = vec![rp.to_string_lossy()];
            let (revoked_links, revoked_grants, revoke_errors) =
                self.revoke_links_for_deleted_paths(&share_id, &deleted_norms);
            // The file is already in trash and links are revoked in memory
            // (fail-closed). If revocation persistence failed, report 500
            // instead of claiming full success; the file stays trashed.
            if !revoke_errors.is_empty() {
                let msg = format!(
                    "file moved to trash but failed to persist revocations: {}",
                    revoke_errors.join("; ")
                );
                log::error!("filebrowser: delete path={} {}", rel, msg);
                return HttpResponse::internal_error(msg);
            }
            // Removal changes parent + ancestors (purge covers both directions).
            let abs = safe.abs_path(&rp);
            invalidate_dir_cache(&self.dir_size_cache, &abs);
            self.emit_file_op(
                &scope,
                "filebrowser.delete",
                json!({
                    "path": rel,
                    "revoked_links": revoked_links,
                    "revoked_grants": revoked_grants,
                }),
                &format!(
                    "path={rel} revoked_links={revoked_links} revoked_grants={revoked_grants}"
                ),
            );
            HttpResponse::ok_json(json!({"ok": true}))
        })
    }

    pub fn handle_download_zip(&self, req: &HttpRequest) -> HttpResponse {
        let scope = match self.resolve_scope(req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let root = scope.root.clone();

        let body: Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(_) => return HttpResponse::bad_request("expected JSON {paths: [...]}"),
        };

        let paths: Vec<String> = match body.get("paths").and_then(|p| p.as_array()) {
            Some(arr) => arr
                .iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .filter(|s| !s.is_empty())
                .collect(),
            None => return HttpResponse::bad_request("paths required"),
        };

        let safe = match open_safe_root(&scope.root) {
            Ok(s) => s,
            Err(e) => return HttpResponse::bad_request(e),
        };
        for rel in &paths {
            match resolve_rel(&safe, rel) {
                Ok(Some(rp)) => {
                    if let Err(resp) = self.check_read(&scope, Some(&rp)) {
                        return resp;
                    }
                }
                Ok(None) => {
                    if let Err(resp) = self.check_read(&scope, None) {
                        return resp;
                    }
                }
                Err(_) => {}
            }
        }
        log::info!(
            "handle_download_zip start count={} paths={:?}",
            paths.len(),
            paths
        );
        let start = std::time::Instant::now();
        let sc = &scope;
        let this = self;
        let zip_result = zip_paths_filtered(&root, &paths, &|p| {
            RelPath::new(p)
                .map(|rp| this.scope_role(sc, Some(&rp)).can_read())
                .unwrap_or(false)
        });
        let resp = match zip_result {
            Ok(resp) => resp,
            Err(e) => {
                log::warn!(
                    "handle_download_zip rejected count={} error={e} elapsed_ms={}",
                    paths.len(),
                    start.elapsed().as_millis()
                );
                return HttpResponse::bad_request(e);
            }
        };
        log::info!(
            "handle_download_zip done count={} status={} bytes_out={} elapsed_ms={}",
            paths.len(),
            resp.status,
            response_content_length(&resp).unwrap_or(0),
            start.elapsed().as_millis()
        );
        if resp.status >= 500 {
            log::error!(
                "handle_download_zip failed count={} status={} body={}",
                paths.len(),
                resp.status,
                String::from_utf8_lossy(&resp.body)
            );
        }
        if resp.status == 200 {
            let joined = paths.join(",");
            self.emit_file_op(
                &scope,
                "filebrowser.download",
                json!({"path": joined, "count": paths.len()}),
                &format!("paths={} count={}", joined, paths.len()),
            );
        }
        resp
    }

    pub fn handle_batch_delete(&self, req: &HttpRequest, deleted_by: &str) -> HttpResponse {
        let scope = match self.resolve_scope(req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let allow_delete = match self.inner.read().as_ref() {
            Some(inner) => inner.allow_delete,
            None => return HttpResponse::internal_error("not running"),
        };

        if !allow_delete {
            return HttpResponse::unauthorized();
        }

        let body: Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(_) => return HttpResponse::bad_request("expected JSON {paths: [...]}"),
        };

        let paths: Vec<String> = match body.get("paths").and_then(|p| p.as_array()) {
            Some(arr) => arr
                .iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .filter(|s| !s.is_empty())
                .collect(),
            None => return HttpResponse::bad_request("paths required"),
        };

        if paths.is_empty() {
            return HttpResponse::bad_request("no paths selected");
        }
        if paths.len() > 500 {
            return HttpResponse::bad_request("too many paths selected (max 500)");
        }

        let who = if deleted_by.is_empty() {
            "filebrowser"
        } else {
            deleted_by
        };
        let safe = match open_safe_root(&scope.root) {
            Ok(s) => s,
            Err(e) => return HttpResponse::bad_request(e),
        };
        let share_id = self.scope_share_id(&scope);
        let Some(trash_manager) = self.trash_manager_for_share(&share_id, &scope.root) else {
            return HttpResponse::internal_error("not running");
        };
        let mut lock_keys: Vec<String> = Vec::new();
        for rel in &paths {
            if let Ok(Some(rp)) = resolve_rel(&safe, rel) {
                lock_keys.push(Self::path_lock_key(&share_id, &rp));
            }
        }
        self.with_path_locks(&lock_keys, || {
            let mut deleted = 0usize;
            let mut deleted_paths: Vec<String> = Vec::new();
            let mut deleted_norms: Vec<String> = Vec::new();
            let mut failed: Vec<Value> = Vec::new();
            // Preflight all paths before mutating anything: 403 for a denied
            // path, 409 when a directory contains a <editor descendant.
            for rel in &paths {
                if let Ok(Some(rp)) = resolve_rel(&safe, rel) {
                    let is_dir = matches!(safe.kind(&rp), Ok(Some(EntryKind::Dir)));
                    if let Err(resp) = self.check_write(&scope, Some(&rp), is_dir) {
                        return resp;
                    }
                }
            }
            for rel in &paths {
                match resolve_rel(&safe, rel) {
                    Err(e) => failed.push(json!({"path": rel, "error": e})),
                    Ok(None) => failed.push(json!({"path": rel, "error": "cannot delete root"})),
                    Ok(Some(rp)) => {
                        let kind = match safe.kind(&rp) {
                            Ok(k) => k,
                            Err(e) => {
                                failed.push(json!({"path": rel, "error": e.to_string()}));
                                continue;
                            }
                        };
                        if kind.is_none() {
                            failed.push(json!({"path": rel, "error": "not found"}));
                            continue;
                        }
                        let abs = safe.abs_path(&rp);
                        let rel_path = rp.as_path().to_path_buf();
                        if let Err(e) = trash_manager.move_to_trash_rel(&rel_path, who) {
                            failed.push(json!({"path": rel, "error": e}));
                            continue;
                        }
                        if matches!(safe.kind(&rp), Ok(Some(_))) {
                            failed.push(json!({"path": rel, "error": "could not move to trash"}));
                        } else {
                            deleted += 1;
                            deleted_paths.push(rel.clone());
                            deleted_norms.push(rp.to_string_lossy());
                            invalidate_dir_cache(&self.dir_size_cache, &abs);
                        }
                    }
                }
            }

            if deleted > 0 {
                let (revoked_links, revoked_grants, revoke_errors) =
                    self.revoke_links_for_deleted_paths(&share_id, &deleted_norms);
                // Files are already in trash and links fail-closed revoked;
                // report 500 if any revocation could not be persisted.
                if !revoke_errors.is_empty() {
                    let msg = format!(
                        "files moved to trash but failed to persist revocations: {}",
                        revoke_errors.join("; ")
                    );
                    log::error!("filebrowser: batch delete count={} {}", deleted, msg);
                    return HttpResponse::internal_error(msg);
                }
                let joined = paths.join(",");
                self.emit_file_op(
                    &scope,
                    "filebrowser.delete",
                    json!({
                        "path": joined,
                        "paths": deleted_paths,
                        "count": deleted,
                        "revoked_links": revoked_links,
                        "revoked_grants": revoked_grants,
                    }),
                    &format!(
                        "paths={} count={} revoked_links={} revoked_grants={}",
                        joined, deleted, revoked_links, revoked_grants
                    ),
                );
            }
            HttpResponse::ok_json(json!({
                "ok": true,
                "deleted": deleted,
                "requested": paths.len(),
                "failed": failed,
            }))
        })
    }

    pub fn handle_rename(&self, req: &HttpRequest) -> HttpResponse {
        let scope = match self.resolve_scope(req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let root = scope.root.clone();

        let body: Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(_) => return HttpResponse::bad_request("expected JSON {from, to}"),
        };

        let from = match body["from"].as_str() {
            Some(p) => p.to_string(),
            None => return HttpResponse::bad_request("from required"),
        };
        let to = match body["to"].as_str() {
            Some(p) => p.to_string(),
            None => return HttpResponse::bad_request("to required"),
        };

        let safe = match open_safe_root(&root) {
            Ok(s) => s,
            Err(e) => return HttpResponse::bad_request(e),
        };
        let rp_from = match resolve_rel(&safe, &from) {
            Ok(Some(p)) => p,
            Ok(None) => return HttpResponse::bad_request("cannot rename root"),
            Err(e) => return HttpResponse::bad_request(e),
        };
        let rp_to = match resolve_rel(&safe, &to) {
            Ok(Some(p)) => p,
            Ok(None) => return HttpResponse::bad_request("cannot rename to root"),
            Err(e) => return HttpResponse::bad_request(e),
        };
        let is_dir = matches!(safe.kind(&rp_from), Ok(Some(EntryKind::Dir)));
        let from_norm = rp_from.to_string_lossy();
        let to_norm = rp_to.to_string_lossy();
        let share_id = self.scope_share_id(&scope);
        let abs_from = safe.abs_path(&rp_from);
        let abs_to = safe.abs_path(&rp_to);
        let lock_keys = [
            Self::path_lock_key(&share_id, &rp_from),
            Self::path_lock_key(&share_id, &rp_to),
        ];
        self.with_path_locks(&lock_keys, || {
            if let Err(resp) = self.check_write(&scope, Some(&rp_from), is_dir) {
                return resp;
            }
            if let Err(resp) = self.check_write(&scope, Some(&rp_to), is_dir) {
                return resp;
            }
            match safe.rename_noreplace(&rp_from, &rp_to) {
                Ok(()) => {
                    let old_links = self.shares.read().clone();
                    let mut next_links = old_links.clone();
                    let changed_links = transform_links_for_rename(
                        &mut next_links,
                        &share_id,
                        &from_norm,
                        &to_norm,
                    );
                    if let Err(e) = self.persist_links(&next_links) {
                        Self::rollback_fs_rename(&safe, &rp_from, &rp_to, &from_norm, &to_norm);
                        return HttpResponse::internal_error(format!(
                            "failed to persist public links: {e}"
                        ));
                    }
                    *self.shares.write() = next_links;

                    let store = self.share_store.read().clone();
                    let grant_report = match store.rename_prefixes(&share_id, &from_norm, &to_norm) {
                        Ok(report) => report,
                        Err(e) => {
                            // rename_prefixes leaves in-memory grants unchanged
                            // on error; do NOT run an inverse rename (it would
                            // move pre-existing destination grants onto the
                            // source). Restore links + filesystem only.
                            *self.shares.write() = old_links.clone();
                            if let Err(persist_err) = self.persist_links(&old_links) {
                                log::error!(
                                    "CRITICAL filebrowser: failed to persist restored public links after rename rollback from={} to={}: {}",
                                    from_norm,
                                    to_norm,
                                    persist_err
                                );
                            }
                            Self::rollback_fs_rename(&safe, &rp_from, &rp_to, &from_norm, &to_norm);
                            return HttpResponse::internal_error(format!(
                                "failed to update share grants: {e}"
                            ));
                        }
                    };

                    // Both source and destination parent chains changed.
                    invalidate_dir_cache(&self.dir_size_cache, &abs_from);
                    invalidate_dir_cache(&self.dir_size_cache, &abs_to);
                    let moved_links = changed_links.len();
                    self.emit_file_op(
                        &scope,
                        "filebrowser.rename",
                        json!({
                            "from": from_norm,
                            "to": to_norm,
                            "path": to_norm,
                            "moved_links": moved_links,
                            "moved_grants": grant_report.moved,
                            "merged_grants": grant_report.merged,
                        }),
                        &format!(
                            "from={} to={} moved_links={} moved_grants={} merged_grants={}",
                            from_norm, to_norm, moved_links, grant_report.moved, grant_report.merged
                        ),
                    );
                    HttpResponse::ok_json(json!({"ok": true}))
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::AlreadyExists
                            | std::io::ErrorKind::DirectoryNotEmpty
                            | std::io::ErrorKind::IsADirectory
                    ) =>
                {
                    HttpResponse::conflict(format!("destination already exists: {to}"))
                }
                Err(e) => HttpResponse::internal_error(e.to_string()),
            }
        })
    }

    fn audit_public_link_created(&self, actor: &str, link: &PublicLink) {
        self.audit(
            "security.share.created",
            json!({
                "actor": actor,
                "share_id": link.share_id,
                "prefix": link.prefix,
                "path": link.path,
                "name": link.name,
                "is_dir": link.is_dir,
                "password_protected": link.password_protected,
                "expires_ms": link.expires_ms,
            }),
            &format!(
                "security.share.created actor={} share_id={} prefix={} path={} name={} is_dir={} password_protected={} expires_ms={:?}",
                actor,
                link.share_id,
                link.prefix,
                link.path,
                link.name,
                link.is_dir,
                link.password_protected,
                link.expires_ms
            ),
        );
    }

    pub fn handle_create_share(&self, req: &HttpRequest, created_by: &str) -> HttpResponse {
        if self.inner.read().is_none() {
            return HttpResponse::internal_error("not running");
        }
        if self.share_store.read().shares().is_empty() {
            return HttpResponse::conflict("no shares configured");
        }
        let body: Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(_) => return HttpResponse::bad_request("expected JSON"),
        };
        let link_ctx = match self.link_share_ctx(req, &body) {
            Ok(c) => c,
            Err(r) => return r,
        };
        let raw_rel = match body.get("prefix").and_then(|v| v.as_str()) {
            Some(p) if !p.trim().is_empty() => p.to_string(),
            _ => return HttpResponse::bad_request("prefix required"),
        };

        let safe = match open_safe_root(&link_ctx.root) {
            Ok(s) => s,
            Err(e) => return HttpResponse::bad_request(e),
        };
        let rp = match resolve_rel(&safe, &raw_rel) {
            Ok(Some(rp)) => rp,
            Ok(None) => return HttpResponse::not_found(format!("{raw_rel} not found")),
            Err(e) => return HttpResponse::bad_request(e),
        };
        let meta = match safe.metadata(&rp) {
            Ok(Some(m)) => m,
            Ok(None) => return HttpResponse::not_found(format!("{raw_rel} not found")),
            Err(e) => return HttpResponse::internal_error(e.to_string()),
        };
        let role = link_ctx.store.role_at(&link_ctx.auth, &link_ctx.share_id, &rp);
        if !role.can_write() {
            return HttpResponse::forbidden();
        }
        let rel_norm = rp.to_string_lossy().to_string();

        let password = body["password"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        let expires_hours = body["expires_hours"].as_u64();

        let token = Uuid::new_v4().to_string().replace('-', "");
        let name = rp.file_name().to_string_lossy().to_string();
        let now = now_ms();
        let password_hash = password.as_deref().map(|pw| {
            let _slot = password_hash_slot();
            crate::crypto::hash_password(pw)
        });

        let link = PublicLink {
            token: token.clone(),
            share_id: link_ctx.share_id.clone(),
            prefix: rel_norm.clone(),
            path: rel_norm,
            is_dir: meta.is_dir(),
            name,
            password_protected: password.is_some(),
            password_hash,
            expires_ms: expires_hours.map(|h| now.saturating_add(h * 3600 * 1000)),
            created_by: created_by.to_string(),
            created_user_id: self.creator_id_for_new_link(created_by),
            created_ms: now,
            download_count: 0,
        };

        {
            let mut guard = self.shares.write();
            guard.insert(token.clone(), link.clone());
            if let Err(e) = self.persist_links(&guard) {
                guard.remove(&token);
                return HttpResponse::internal_error(format!(
                    "failed to persist public links: {e}"
                ));
            }
        }
        self.audit_public_link_created(created_by, &link);

        let url = format!("/s/{}", token);
        let share_view = link.to_public_json();
        HttpResponse::ok_json(json!({"ok": true, "token": token, "url": url, "share": share_view}))
    }

    /// Create one public link per path. Keeps the single-link behaviour
    /// (one token per file or folder) and just runs it in a loop, so every
    /// entry in the response can be opened and revoked on its own.
    pub fn handle_batch_share(&self, req: &HttpRequest, created_by: &str) -> HttpResponse {
        if self.inner.read().is_none() {
            return HttpResponse::internal_error("not running");
        }
        if self.share_store.read().shares().is_empty() {
            return HttpResponse::conflict("no shares configured");
        }
        let body: Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(_) => return HttpResponse::bad_request("expected JSON {paths: [...]}"),
        };
        let link_ctx = match self.link_share_ctx(req, &body) {
            Ok(c) => c,
            Err(r) => return r,
        };

        let paths: Vec<String> = match body.get("paths").and_then(|p| p.as_array()) {
            Some(arr) => arr
                .iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .filter(|s| !s.is_empty())
                .collect(),
            None => return HttpResponse::bad_request("paths required"),
        };
        if paths.is_empty() {
            return HttpResponse::bad_request("no paths selected");
        }
        if paths.len() > 100 {
            return HttpResponse::bad_request("too many paths selected (max 100)");
        }

        let password = body["password"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        let expires_hours = body["expires_hours"].as_u64();

        let mut new_links: Vec<(PublicLink, String)> = Vec::new();
        let mut failed: Vec<Value> = Vec::new();
        let created_user_id = self.creator_id_for_new_link(created_by);
        let safe = match open_safe_root(&link_ctx.root) {
            Ok(s) => s,
            Err(e) => return HttpResponse::bad_request(e),
        };
        for rel in paths {
            let rp = match resolve_rel(&safe, &rel) {
                Ok(Some(rp)) => rp,
                Ok(None) => {
                    failed.push(json!({"path": rel, "error": "not found"}));
                    continue;
                }
                Err(e) => {
                    failed.push(json!({"path": rel, "error": e}));
                    continue;
                }
            };
            let meta = match safe.metadata(&rp) {
                Ok(Some(m)) => m,
                Ok(None) => {
                    failed.push(json!({"path": rel, "error": "not found"}));
                    continue;
                }
                Err(e) => {
                    failed.push(json!({"path": rel, "error": e.to_string()}));
                    continue;
                }
            };
            if !link_ctx
                .store
                .role_at(&link_ctx.auth, &link_ctx.share_id, &rp)
                .can_write()
            {
                failed.push(json!({"path": rel, "error": "forbidden — editor role required"}));
                continue;
            }
            let token = Uuid::new_v4().to_string().replace('-', "");
            let name = rp.file_name().to_string_lossy().to_string();
            let rel_norm = rp.to_string_lossy().to_string();
            let now = now_ms();
            let password_hash = password.as_deref().map(|pw| {
                let _slot = password_hash_slot();
                crate::crypto::hash_password(pw)
            });
            let link = PublicLink {
                token: token.clone(),
                share_id: link_ctx.share_id.clone(),
                prefix: rel_norm.clone(),
                path: rel_norm,
                is_dir: meta.is_dir(),
                name,
                password_protected: password.is_some(),
                password_hash,
                expires_ms: expires_hours.map(|h| now.saturating_add(h * 3600 * 1000)),
                created_by: created_by.to_string(),
                created_user_id: created_user_id.clone(),
                created_ms: now,
                download_count: 0,
            };
            new_links.push((link, rel));
        }

        if !new_links.is_empty() {
            let mut guard = self.shares.write();
            let mut inserted: Vec<String> = Vec::with_capacity(new_links.len());
            for (link, _) in &new_links {
                guard.insert(link.token.clone(), link.clone());
                inserted.push(link.token.clone());
            }
            if let Err(e) = self.persist_links(&guard) {
                for tok in inserted {
                    guard.remove(&tok);
                }
                return HttpResponse::internal_error(format!(
                    "failed to persist public links: {e}"
                ));
            }
        }

        let mut shares_out: Vec<Value> = Vec::with_capacity(new_links.len());
        for (link, rel) in new_links {
            self.audit_public_link_created(created_by, &link);
            let url = format!("/s/{}", link.token);
            shares_out.push(json!({
                "token": link.token,
                "url": url,
                "path": rel,
                "share_id": link.share_id,
                "prefix": link.prefix,
            }));
        }

        HttpResponse::ok_json(json!({
            "ok": true,
            "shares": shares_out,
            "failed": failed,
        }))
    }

    pub fn handle_list_shares(&self, req: &HttpRequest) -> HttpResponse {
        let Some(caller) = Self::auth_from_req(req) else {
            return HttpResponse::unauthorized();
        };
        let store = self.share_store.read().clone();
        let candidates: Vec<PublicLink> = self.shares.read().values().cloned().collect();
        let mut shares: Vec<Value> = Vec::new();
        for link in candidates {
            if link.is_expired() || link.share_id.trim().is_empty() {
                continue;
            }
            let Some(def) = store.get_share(&link.share_id) else {
                continue;
            };
            if self.resolve_link_creator(&link).is_none() {
                continue;
            }
            let is_admin = caller.is_admin();
            let is_owner = def.owner == caller.username;
            let is_creator = self.link_creator_matches_username(&link, &caller.username);
            if !(is_admin || is_owner || is_creator) {
                continue;
            }
            let Ok(Some(rp)) = parse_rel(link.path.trim()) else {
                continue;
            };
            if !store.role_at(&caller, &def.id, &rp).can_read() {
                continue;
            }
            let prefix_trim = link.prefix.trim();
            if !prefix_trim.is_empty()
                && prefix_trim != link.path.trim()
                && !parse_rel(prefix_trim)
                    .ok()
                    .map(|pr| match pr {
                        Some(prp) => store.role_at(&caller, &def.id, &prp).can_read(),
                        None => store.root_role(&caller, &def.id).can_read(),
                    })
                    .unwrap_or(false)
            {
                continue;
            }
            let mut view = link.to_public_json();
            if let Some(obj) = view.as_object_mut() {
                obj.insert("can_manage".into(), json!(true));
            }
            shares.push(view);
        }
        shares.sort_by(|a, b| {
            a["created_ms"]
                .as_u64()
                .cmp(&b["created_ms"].as_u64())
                .then_with(|| a["token"].as_str().cmp(&b["token"].as_str()))
        });
        HttpResponse::ok_json(json!({"shares": shares}))
    }

    pub fn handle_delete_share(&self, req: &HttpRequest, user: &str, role: &str) -> HttpResponse {
        let token = match query_param(&req.query, "token") {
            Some(t) => t,
            None => return HttpResponse::bad_request("token required"),
        };

        let existing = {
            let Some(existing) = self.shares.read().get(&token).cloned() else {
                return HttpResponse::not_found("share not found");
            };
            let is_admin = role == "admin"
                || req
                    .auth
                    .as_ref()
                    .map(|a| a.is_admin() && a.username == user)
                    .unwrap_or(false);
            let is_share_owner = self
                .share_store
                .read()
                .get_share(&existing.share_id)
                .map(|s| s.owner == user)
                .unwrap_or(false);
            let is_creator = self.link_creator_matches_username(&existing, user);
            if !(is_admin || is_share_owner || is_creator) {
                return HttpResponse::unauthorized();
            }
            existing
        };

        {
            let mut guard = self.shares.write();
            let Some(current) = guard.get(&token).cloned() else {
                return HttpResponse::not_found("share not found");
            };
            guard.remove(&token);
            if let Err(e) = self.persist_links(&guard) {
                guard.insert(token.clone(), current);
                return HttpResponse::internal_error(format!(
                    "failed to persist public links: {e}"
                ));
            }
        }
        let tp = token_prefix(&token);
        self.audit(
            "security.share.revoked",
            json!({
                "actor": user,
                "token_prefix": tp,
                "share_id": existing.share_id,
                "prefix": existing.prefix,
                "path": existing.path,
            }),
            &format!(
                "security.share.revoked actor={} token_prefix={} share_id={} prefix={} path={}",
                user, tp, existing.share_id, existing.prefix, existing.path
            ),
        );
        HttpResponse::ok_json(json!({"ok": true}))
    }

    fn remove_invalid_share_link(&self, token: &str, tp: &str) {
        let mut guard = self.shares.write();
        let removed = guard.remove(token).is_some();
        if removed {
            if let Err(e) = self.persist_links(&guard) {
                log::error!(
                    "filebrowser: failed to persist public links after removing invalid creator link token_prefix={}: {}",
                    tp, e
                );
            }
            log::info!(
                "filebrowser: removed public link with unresolved creator token_prefix={}",
                tp
            );
        }
    }

    fn bind_legacy_link_creator(&self, token: &str, user_id: &str, tp: &str) {
        let mut guard = self.shares.write();
        let mut changed = false;
        if let Some(link) = guard.get_mut(token) {
            if link.created_user_id.trim().is_empty() {
                link.created_user_id = user_id.to_string();
                changed = true;
            }
        }
        if changed {
            if let Err(e) = self.persist_links(&guard) {
                log::warn!(
                    "filebrowser: failed to persist legacy creator binding token_prefix={}: {}",
                    tp, e
                );
            }
        }
    }

    pub fn handle_share_access(&self, req: &HttpRequest, token: &str) -> HttpResponse {
        if self.inner.read().is_none() {
            return HttpResponse::internal_error("not running");
        }
        let tp = token_prefix(token);
        let share = match self
            .shares
            .read()
            .get(token)
            .filter(|s| !s.is_expired())
            .cloned()
        {
            Some(s) => s,
            None => return share_error_page("This share link is not valid or has expired."),
        };

        let store = self.share_store.read().clone();
        if share.share_id.trim().is_empty() {
            return share_error_page_status(404, "This share link is no longer valid.");
        }
        let Some(def) = store.get_share(&share.share_id) else {
            return share_error_page_status(404, "This share link is no longer valid.");
        };
        let root = PathBuf::from(&def.path);
        let Some(creator) = self.resolve_link_creator(&share) else {
            self.remove_invalid_share_link(token, &tp);
            return share_error_page_status(404, "This share link is no longer available.");
        };
        if creator.legacy_bind {
            if let Some(uid) = creator.user_id.as_deref() {
                self.bind_legacy_link_creator(token, uid, &tp);
            }
        }
        let auth = AuthContext {
            username: creator.username,
            display_name: creator.display_name,
            groups: creator.groups,
            method: bytehive_core::users::AuthMethod::DevMode,
        };
        // Require read access on the actual served path. Legacy links whose
        // prefix differs from path must also be readable on the prefix
        // (legacy mismatches are canonicalized on load, but in-memory or
        // unparseable legacy values fail closed here).
        let role_for = |raw: &str| -> Role {
            match parse_rel(raw.trim()) {
                Ok(Some(rp)) => store.role_at(&auth, &share.share_id, &rp),
                Ok(None) => store.root_role(&auth, &share.share_id),
                Err(_) => Role::None,
            }
        };
        if !role_for(&share.path).can_read() {
            return share_error_page_status(404, "This share link is no longer available.");
        }
        let prefix_trim = share.prefix.trim();
        if !prefix_trim.is_empty()
            && prefix_trim != share.path.trim()
            && !role_for(prefix_trim).can_read()
        {
            return share_error_page_status(404, "This share link is no longer available.");
        }

        if share.password_protected {
            if req.method == "POST" {
                let ip = header_value(&req.headers, CLIENT_IP_HEADER)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("unknown");
                let attempt_key = format!("{token}|{ip}");
                if self.password_limiter.check_and_record(&attempt_key).is_err() {
                    return share_error_page_status(
                        429,
                        "Too many password attempts — try again later.",
                    );
                }
                let content_type = header_value(&req.headers, "content-type")
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let provided = if content_type
                    .starts_with("application/x-www-form-urlencoded")
                {
                    form_param(&req.body, "password").unwrap_or_default()
                } else if let Ok(body) = serde_json::from_slice::<Value>(&req.body) {
                    body["password"].as_str().unwrap_or("").to_string()
                } else {
                    // Fallback for form posts without a content-type header.
                    form_param(&req.body, "password").unwrap_or_default()
                };
                let password_ok = {
                    let _slot = password_hash_slot();
                    share.check_password(&provided)
                };
                if !password_ok {
                    return share_password_page(token, true);
                }
                self.password_limiter.clear(&attempt_key);
            } else {
                return share_password_page(token, false);
            }
        }

        let safe = match open_safe_root(&root) {
            Ok(s) => s,
            Err(e) => return share_error_page(&e),
        };
        let rp = match resolve_rel(&safe, &share.path) {
            Ok(Some(rp)) => rp,
            Ok(None) => return share_error_page("The shared file no longer exists."),
            Err(e) => return share_error_page(&e),
        };
        let meta = match safe.metadata(&rp) {
            Ok(Some(m)) => m,
            Ok(None) => return share_error_page("The shared file no longer exists."),
            Err(e) => return share_error_page(&e.to_string()),
        };

        {
            let mut guard = self.shares.write();
            if let Some(s) = guard.get_mut(token) {
                s.download_count = s.download_count.saturating_add(1);
            }
            if let Err(e) = self.persist_links(&guard) {
                log::warn!(
                    "filebrowser: failed to persist public links after download_count increment token_prefix={}: {}",
                    tp,
                    e
                );
            }
        }

        if meta.is_dir() {
            log::info!("handle_share_access zip dir start token_prefix={tp} path={}", share.path);
            let start = std::time::Instant::now();
            let abs = safe.abs_path(&rp);
            let resp = zip_directory_filtered(&abs, &share.path, &root, &|p| {
                RelPath::new(p)
                    .map(|rp| store.role_at(&auth, &share.share_id, &rp).can_read())
                    .unwrap_or(false)
            });
            log::info!(
                "handle_share_access zip dir done token_prefix={tp} status={} bytes_out={} elapsed_ms={}",
                resp.status,
                response_content_length(&resp).unwrap_or(0),
                start.elapsed().as_millis()
            );
            if resp.status >= 500 {
                log::error!(
                    "handle_share_access zip dir failed token_prefix={tp} status={} body={}",
                    resp.status,
                    String::from_utf8_lossy(&resp.body)
                );
            }
            resp
        } else {
            let ct = mime_for_file(&share.path);
            let name = rp.file_name().to_string_lossy().to_string();
            let range_header = header_value(&req.headers, "range").map(|s| s.to_string());
            file_response(
                &safe,
                &rp,
                ct,
                DispositionKind::Attachment,
                &name,
                range_header.as_deref(),
                &HashMap::new(),
            )
        }
    }

    pub fn handle_preview(&self, req: &HttpRequest) -> HttpResponse {
        let scope = match self.resolve_scope(req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let root = scope.root.clone();

        let rel = match query_param(&req.query, "path") {
            Some(p) => p,
            None => return HttpResponse::bad_request("path required"),
        };

        let safe = match open_safe_root(&root) {
            Ok(s) => s,
            Err(e) => return HttpResponse::bad_request(e),
        };
        let rp = match resolve_rel(&safe, &rel) {
            Ok(Some(rp)) => rp,
            Ok(None) => return HttpResponse::bad_request("cannot preview the root"),
            Err(e) => return HttpResponse::bad_request(e),
        };
        if let Err(resp) = self.check_read(&scope, Some(&rp)) {
            return resp;
        }
        match safe.metadata(&rp) {
            Ok(Some(m)) if m.is_dir() => {
                return HttpResponse::bad_request("cannot preview a directory")
            }
            _ => {}
        }

        let ct = mime_for_file(&rel);
        let name = rp.file_name().to_string_lossy().to_string();
        let disposition = if mime_is_active(ct) {
            DispositionKind::Attachment
        } else {
            DispositionKind::Inline
        };
        let mut extra = HashMap::with_capacity(1);
        extra.insert("cache-control".into(), "private, max-age=60".into());
        let range_header = header_value(&req.headers, "range").map(|s| s.to_string());
        file_response(
            &safe,
            &rp,
            ct,
            disposition,
            &name,
            range_header.as_deref(),
            &extra,
        )
    }

    pub fn handle_read(&self, req: &HttpRequest) -> HttpResponse {
        let scope = match self.resolve_scope(req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let root = scope.root.clone();

        let rel = match query_param(&req.query, "path") {
            Some(p) => p,
            None => return HttpResponse::bad_request("path required"),
        };

        let force = query_param(&req.query, "force")
            .map(|v| v == "1" || v == "true")
            .unwrap_or(false);

        let safe = match open_safe_root(&root) {
            Ok(s) => s,
            Err(e) => return HttpResponse::bad_request(e),
        };
        let rp = match resolve_rel(&safe, &rel) {
            Ok(Some(rp)) => rp,
            Ok(None) => return HttpResponse::bad_request("cannot read the root"),
            Err(e) => return HttpResponse::bad_request(e),
        };
        if let Err(resp) = self.check_read(&scope, Some(&rp)) {
            return resp;
        }
        let meta = match safe.metadata(&rp) {
            Ok(Some(m)) => m,
            Ok(None) => return HttpResponse::internal_error(format!("not found: {rel}")),
            Err(e) => return HttpResponse::internal_error(e.to_string()),
        };

        if meta.is_dir() {
            return HttpResponse::bad_request("cannot read a directory");
        }

        if meta.size > EDITOR_MAX_READ_BYTES {
            return HttpResponse::bad_request(format!(
                "file too large to edit ({} MB > 2 MB limit)",
                meta.size / (1024 * 1024)
            ));
        }

        if !force && !is_text_file(&rel) && !sniff_safe(&safe, &rp) {
            return HttpResponse::bad_request(
                "file does not appear to be text. Use force=1 to open anyway.",
            );
        }

        match safe.read(&rp) {
            Err(e) => HttpResponse::internal_error(e.to_string()),
            Ok(bytes) => {
                let hash = crate::crypto::content_hash(&bytes);
                let (content, is_binary) = match String::from_utf8(bytes) {
                    Ok(text) => (Value::String(text), false),
                    Err(_) => (Value::Null, true),
                };
                let lang = monaco_language(&rel);
                HttpResponse::ok_json(json!({
                    "content":   content,
                    "is_binary": is_binary,
                    "hash":      hash,
                    "size":      meta.size,
                    "language":  lang,
                    "path":      rel,
                    "forced":    force,
                }))
                .with_header("x-content-type-options", "nosniff")
            }
        }
    }

    fn editor_write_response(
        &self,
        scope: &RequestScope,
        rel: &str,
        abs: &Path,
        size: usize,
        hash: &str,
    ) -> HttpResponse {
        invalidate_dir_cache(&self.dir_size_cache, abs);
        self.emit_file_op(
            scope,
            "filebrowser.write",
            json!({"path": rel}),
            &format!("path={rel} size={size}"),
        );
        HttpResponse::ok_json(json!({
            "ok":     true,
            "path":   rel,
            "size":   size,
            "hash":   hash,
        }))
    }

    /// Inspect an existing regular file once: stream it through blake3 in
    /// fixed-size chunks (never loading arbitrarily large files into memory),
    /// validate UTF-8 incrementally, and retain content only when the whole
    /// file is valid UTF-8 and at most `EDITOR_MAX_READ_BYTES`.
    fn inspect_existing_editor_file(
        safe: &SafeRoot,
        rp: &RelPath,
    ) -> Result<ExistingEditorFile, String> {
        use std::io::Read;
        let mut file = safe.open_read(rp).map_err(|e| e.to_string())?;
        let declared_size = file.metadata().map(|m| m.len()).unwrap_or(0);
        let mut hasher = blake3::Hasher::new();
        let mut buf = [0u8; 64 * 1024];
        let mut total: u64 = 0;
        let mut utf8_pending: Vec<u8> = Vec::new();
        let mut utf8_valid = true;
        let mut retain = declared_size <= EDITOR_MAX_READ_BYTES;
        let mut retained: Vec<u8> = if retain {
            Vec::with_capacity(declared_size as usize)
        } else {
            Vec::new()
        };
        loop {
            let n = file.read(&mut buf).map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            let chunk = &buf[..n];
            hasher.update(chunk);
            total = total.saturating_add(n as u64);
            if retain {
                if total > EDITOR_MAX_READ_BYTES {
                    retain = false;
                    retained.clear();
                } else {
                    retained.extend_from_slice(chunk);
                }
            }
            if utf8_valid {
                utf8_pending.extend_from_slice(chunk);
                match std::str::from_utf8(&utf8_pending) {
                    Ok(_) => utf8_pending.clear(),
                    Err(e) => {
                        if e.error_len().is_some() {
                            utf8_valid = false;
                            utf8_pending.clear();
                        } else {
                            // Keep only the trailing incomplete UTF-8 sequence
                            // spanning the chunk boundary.
                            utf8_pending = utf8_pending[e.valid_up_to()..].to_vec();
                        }
                    }
                }
            }
        }
        if !utf8_pending.is_empty() {
            utf8_valid = false;
        }
        let content = if utf8_valid && retain {
            String::from_utf8(retained).ok()
        } else {
            None
        };
        Ok(ExistingEditorFile {
            hash: hasher.finalize().to_hex().to_string(),
            size: total,
            is_binary: !utf8_valid,
            content,
        })
    }

    fn editor_conflict_response(state: &ExistingEditorFile, code: &str) -> HttpResponse {
        let mut body = json!({
            "error": "conflict",
            "code": code,
            "current_hash": state.hash,
            "current_size": state.size,
            "is_binary": state.is_binary,
        });
        if let Some(content) = &state.content {
            body["current_content"] = Value::String(content.clone());
        }
        conflict_json(body)
    }

    /// Check an existing regular file against the caller's base hash, returning
    /// the appropriate 409 conflict response when it cannot be overwritten.
    fn existing_editor_conflict(
        state: &ExistingEditorFile,
        base_hash: Option<&str>,
    ) -> Result<(), HttpResponse> {
        if state.is_binary {
            return Err(Self::editor_conflict_response(state, "binary_read_only"));
        }
        match base_hash {
            None => Err(Self::editor_conflict_response(state, "missing_base_hash")),
            Some(base) if base != state.hash => {
                Err(Self::editor_conflict_response(state, "hash_mismatch"))
            }
            Some(_) => Ok(()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn write_editor_file_checked(
        &self,
        scope: &RequestScope,
        safe: &SafeRoot,
        rp: &RelPath,
        rel: &str,
        content: &str,
        base_hash: Option<&str>,
        force: bool,
    ) -> HttpResponse {
        let kind = match safe.kind(rp) {
            Ok(k) => k,
            Err(e) => return HttpResponse::internal_error(e.to_string()),
        };
        match kind {
            Some(EntryKind::Symlink) => return HttpResponse::bad_request("not found"),
            Some(EntryKind::Dir) => {
                return conflict_json(json!({
                    "error": "conflict",
                    "code": "is_directory",
                }));
            }
            Some(EntryKind::Other) => {
                return conflict_json(json!({
                    "error": "conflict",
                    "code": "not_a_file",
                }));
            }
            _ => {}
        }
        let existing = if matches!(kind, Some(EntryKind::File)) {
            match Self::inspect_existing_editor_file(safe, rp) {
                Ok(state) => Some(state),
                Err(e) => return HttpResponse::internal_error(e),
            }
        } else {
            None
        };
        if let Some(state) = &existing {
            if state.is_binary {
                return Self::editor_conflict_response(state, "binary_read_only");
            }
        }
        if kind.is_none() && base_hash.is_some() {
            return conflict_json(json!({
                "error": "conflict",
                "code": "file_deleted",
                "current_hash": null,
                "current_size": 0,
                "is_binary": false,
            }));
        }
        if !force && !is_text_file(rel) {
            let ok_by_content = matches!(kind, Some(EntryKind::File)) && sniff_safe(safe, rp);
            if !ok_by_content {
                return HttpResponse::bad_request(
                    "file type not writable via editor. Pass \"force\": true to override.",
                );
            }
        }
        let new_bytes = content.as_bytes();
        let new_hash = crate::crypto::content_hash(new_bytes);
        let abs = safe.abs_path(rp);
        match kind {
            Some(EntryKind::File) => {
                let state = existing.expect("inspected existing file");
                if let Err(resp) = Self::existing_editor_conflict(&state, base_hash) {
                    return resp;
                }
                match safe.write_atomic(rp, new_bytes) {
                    Ok(()) => self.editor_write_response(
                        scope,
                        rel,
                        &abs,
                        new_bytes.len(),
                        &new_hash,
                    ),
                    Err(e) => HttpResponse::internal_error(e.to_string()),
                }
            }
            None => {
                match safe.write_atomic_noreplace(rp, new_bytes) {
                    Ok(()) => self.editor_write_response(
                        scope,
                        rel,
                        &abs,
                        new_bytes.len(),
                        &new_hash,
                    ),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        match Self::inspect_existing_editor_file(safe, rp) {
                            Err(e) => HttpResponse::internal_error(e),
                            Ok(state) => Self::editor_conflict_response(
                                &state,
                                if state.is_binary {
                                    "binary_read_only"
                                } else {
                                    "missing_base_hash"
                                },
                            ),
                        }
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::IsADirectory
                                | std::io::ErrorKind::NotADirectory
                        ) =>
                    {
                        conflict_json(json!({
                            "error": "conflict",
                            "code": "not_a_file",
                        }))
                    }
                    Err(e) => HttpResponse::internal_error(e.to_string()),
                }
            }
            _ => unreachable!(),
        }
    }

    pub fn handle_write(&self, req: &HttpRequest) -> HttpResponse {
        let scope = match self.resolve_scope(req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let max_upload_bytes = match self.inner.read().as_ref() {
            Some(i) => i.max_upload_bytes,
            None => return HttpResponse::internal_error("not running"),
        };

        if req.body.len() as u64 > max_upload_bytes {
            return HttpResponse::bad_request(format!(
                "content exceeds limit of {} MB",
                max_upload_bytes / (1024 * 1024)
            ));
        }

        let body: Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(_) => return HttpResponse::bad_request("expected JSON {path, content}"),
        };

        let rel = match body["path"].as_str() {
            Some(p) => p.to_string(),
            None => return HttpResponse::bad_request("path required"),
        };
        let content = match body["content"].as_str() {
            Some(c) => c.to_string(),
            None => return HttpResponse::bad_request("content required"),
        };
        let base_hash = body["base_hash"]
            .as_str()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let force = body["force"].as_bool().unwrap_or(false);

        let safe = match open_safe_root(&scope.root) {
            Ok(s) => s,
            Err(e) => return HttpResponse::bad_request(e),
        };
        let rp = match resolve_rel(&safe, &rel) {
            Ok(Some(rp)) => rp,
            Ok(None) => return HttpResponse::bad_request("cannot write the root"),
            Err(e) => return HttpResponse::bad_request(e),
        };
        if let Err(resp) = self.check_write(&scope, Some(&rp), false) {
            return resp;
        }

        let lock_key = Self::path_lock_key(&self.scope_share_id(&scope), &rp);
        self.with_path_locks(&[lock_key], || {
            self.write_editor_file_checked(
                &scope,
                &safe,
                &rp,
                &rel,
                &content,
                base_hash.as_deref(),
                force,
            )
        })
    }

    pub fn handle_copy(&self, req: &HttpRequest) -> HttpResponse {
        let scope = match self.resolve_scope(req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let root = scope.root.clone();

        let body: Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(_) => return HttpResponse::bad_request("expected JSON {from, to}"),
        };

        let from = match body["from"].as_str() {
            Some(p) => p.to_string(),
            None => return HttpResponse::bad_request("from required"),
        };
        let to = match body["to"].as_str() {
            Some(p) => p.to_string(),
            None => return HttpResponse::bad_request("to required"),
        };

        let safe = match open_safe_root(&root) {
            Ok(s) => s,
            Err(e) => return HttpResponse::bad_request(e),
        };
        let rp_from = match resolve_rel(&safe, &from) {
            Ok(Some(p)) => p,
            Ok(None) => return HttpResponse::bad_request("cannot copy root"),
            Err(e) => return HttpResponse::bad_request(e),
        };
        let rp_to = match resolve_rel(&safe, &to) {
            Ok(Some(p)) => p,
            Ok(None) => return HttpResponse::bad_request("cannot copy to root"),
            Err(e) => return HttpResponse::bad_request(e),
        };

        let from_meta = match safe.metadata(&rp_from) {
            Ok(Some(m)) => m,
            Ok(None) => return HttpResponse::not_found(format!("{from} not found")),
            Err(e) => return HttpResponse::internal_error(e.to_string()),
        };
        if from_meta.is_dir() {
            // ok
        } else if !from_meta.is_file() {
            return HttpResponse::not_found(format!("{from} not found"));
        }
        let is_dir = from_meta.is_dir();
        if let Err(resp) = self.check_write(&scope, Some(&rp_from), is_dir) {
            return resp;
        }
        if let Err(resp) = self.check_write(&scope, Some(&rp_to), is_dir) {
            return resp;
        }
        if matches!(safe.kind(&rp_to), Ok(Some(_))) {
            return HttpResponse::bad_request(format!("destination {to} already exists"));
        }

        let abs_to = safe.abs_path(&rp_to);
        match copy_entry_rel(&safe, &rp_from, &rp_to) {
            Ok(()) => {
                invalidate_dir_cache(&self.dir_size_cache, &abs_to);
                self.emit_file_op(
                    &scope,
                    "filebrowser.copy",
                    json!({"from": &from, "to": &to, "path": &to}),
                    &format!("from={from} to={to}"),
                );
                HttpResponse::ok_json(json!({"ok": true, "from": from, "to": to}))
            }
            Err(e) => HttpResponse::internal_error(e),
        }
    }

    pub fn handle_batch_copy(&self, req: &HttpRequest) -> HttpResponse {
        let scope = match self.resolve_scope(req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let root = scope.root.clone();

        let body: Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(_) => return HttpResponse::bad_request("expected JSON"),
        };

        // Two shapes: {copies: [{from, to}]} for explicit renames, or
        // {paths: [...], dest_dir: "folder"} to copy everything into one folder.
        let mut jobs: Vec<(String, String)> = Vec::new();
        if let Some(copies) = body.get("copies").and_then(|c| c.as_array()) {
            jobs.reserve(copies.len());
            for c in copies {
                let from = c.get("from").and_then(|v| v.as_str()).unwrap_or("");
                let to = c.get("to").and_then(|v| v.as_str()).unwrap_or("");
                if from.is_empty() || to.is_empty() {
                    continue;
                }
                jobs.push((from.to_string(), to.to_string()));
            }
            if jobs.is_empty() {
                return HttpResponse::bad_request("no valid copies");
            }
        } else {
            let paths: Vec<String> = match body.get("paths").and_then(|p| p.as_array()) {
                Some(arr) => arr
                    .iter()
                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                    .filter(|s| !s.is_empty())
                    .collect(),
                None => {
                    return HttpResponse::bad_request(
                        "expected {paths: [...], dest_dir} or {copies: [{from, to}]}",
                    )
                }
            };
            if paths.is_empty() {
                return HttpResponse::bad_request("no paths selected");
            }
            if paths.len() > 500 {
                return HttpResponse::bad_request("too many paths selected (max 500)");
            }
            let dest_dir = body.get("dest_dir").and_then(|v| v.as_str()).unwrap_or("");
            // Validate the destination folder early so traversal is rejected
            // before anything is copied.
            let safe = match open_safe_root(&root) {
                Ok(s) => s,
                Err(e) => return HttpResponse::bad_request(e),
            };
            match resolve_rel(&safe, dest_dir) {
                Ok(Some(rp)) => {
                    if let Err(resp) = self.check_write(&scope, Some(&rp), false) {
                        return resp;
                    }
                    match safe.metadata(&rp) {
                        Ok(Some(m)) if m.is_dir() => {}
                        Ok(Some(_)) => {
                            return HttpResponse::bad_request("destination is not a folder")
                        }
                        Ok(None) => {
                            if let Err(e) = safe.create_dir_all(&rp) {
                                return HttpResponse::internal_error(e.to_string());
                            }
                        }
                        Err(e) => return HttpResponse::internal_error(e.to_string()),
                    }
                }
                Ok(None) => {}
                Err(e) => return HttpResponse::bad_request(e),
            }
            jobs.reserve(paths.len());
            for p in paths {
                let base = p.rsplit('/').next().unwrap_or(&p).to_string();
                if base.is_empty() {
                    continue;
                }
                let to = if dest_dir.is_empty() {
                    base
                } else {
                    format!("{}/{}", dest_dir.trim_end_matches('/'), base)
                };
                jobs.push((p, to));
            }
        }

        if jobs.len() > 500 {
            return HttpResponse::bad_request("too many copies (max 500)");
        }

        let mut copied: Vec<Value> = Vec::new();
        let mut copied_paths: Vec<String> = Vec::new();
        let mut failed: Vec<Value> = Vec::new();
        let safe = match open_safe_root(&root) {
            Ok(s) => s,
            Err(e) => return HttpResponse::bad_request(e),
        };
        // Atomic no-partial preflight: deny before copying anything.
        for (from, to) in &jobs {
            let Ok(Some(rp_from)) = resolve_rel(&safe, from) else {
                continue;
            };
            let is_dir = matches!(
                safe.metadata(&rp_from).ok().flatten().map(|m| m.kind),
                Some(EntryKind::Dir)
            );
            if let Err(resp) = self.check_write(&scope, Some(&rp_from), is_dir) {
                return resp;
            }
            if let Ok(Some(rp_to)) = resolve_rel(&safe, to) {
                if let Err(resp) = self.check_write(&scope, Some(&rp_to), is_dir) {
                    return resp;
                }
            }
        }
        for (from, to) in jobs {
            let rp_from = match resolve_rel(&safe, &from) {
                Ok(Some(p)) => p,
                Ok(None) => {
                    failed.push(json!({"path": from, "error": "cannot copy root"}));
                    continue;
                }
                Err(e) => {
                    failed.push(json!({"path": from, "error": e}));
                    continue;
                }
            };
            let rp_to = match resolve_rel(&safe, &to) {
                Ok(Some(p)) => p,
                Ok(None) => {
                    failed.push(json!({"path": from, "error": "cannot copy to root"}));
                    continue;
                }
                Err(e) => {
                    failed.push(json!({"path": from, "error": e}));
                    continue;
                }
            };
            match safe.metadata(&rp_from) {
                Ok(Some(m)) if m.kind == EntryKind::Dir || m.kind == EntryKind::File => {}
                Ok(_) => {
                    failed.push(json!({"path": from, "error": "not found"}));
                    continue;
                }
                Err(e) => {
                    failed.push(json!({"path": from, "error": e.to_string()}));
                    continue;
                }
            }
            if matches!(safe.kind(&rp_to), Ok(Some(_))) {
                failed.push(json!({"path": from, "to": to, "error": "destination already exists"}));
                continue;
            }
            if let Some(parent) = rp_to.parent() {
                if let Err(e) = safe.create_dir_all(&parent) {
                    failed.push(json!({"path": from, "error": e.to_string()}));
                    continue;
                }
            }
            let abs_to = safe.abs_path(&rp_to);
            match copy_entry_rel(&safe, &rp_from, &rp_to) {
                Ok(()) => {
                    invalidate_dir_cache(&self.dir_size_cache, &abs_to);
                    copied_paths.push(to.clone());
                    copied.push(json!({"from": from, "to": to}))
                }
                Err(e) => failed.push(json!({"path": from, "error": e})),
            }
        }

        if !copied.is_empty() {
            let joined = copied_paths.join(",");
            self.emit_file_op(
                &scope,
                "filebrowser.copy",
                json!({"paths": copied_paths, "count": copied.len()}),
                &format!("paths={} count={}", joined, copied.len()),
            );
        }

        HttpResponse::ok_json(json!({
            "ok": true,
            "copied": copied,
            "failed": failed,
        }))
    }

    pub fn handle_search(&self, req: &HttpRequest) -> HttpResponse {
        let scope = match self.resolve_scope(req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let root = scope.root.clone();

        let rel = query_param(&req.query, "path").unwrap_or_default();
        let query = match query_param(&req.query, "q") {
            Some(q) if !q.is_empty() => q.to_lowercase(),
            _ => return HttpResponse::bad_request("q required"),
        };
        let max_results: usize = query_param(&req.query, "max_results")
            .and_then(|s| s.parse().ok())
            .unwrap_or(200)
            .min(500);

        let safe = match open_safe_root(&root) {
            Ok(s) => s,
            Err(e) => return HttpResponse::bad_request(e),
        };
        let base_rp = match resolve_rel(&safe, &rel) {
            Ok(p) => p,
            Err(e) => return HttpResponse::bad_request(e),
        };
        if let Some(rp) = &base_rp {
            match safe.metadata(rp) {
                Ok(Some(m)) if m.is_dir() => {}
                Ok(_) => return HttpResponse::bad_request("path must be a directory"),
                Err(e) => return HttpResponse::internal_error(e.to_string()),
            }
            if let Err(resp) = self.check_read(&scope, Some(rp)) {
                return resp;
            }
        } else if !self.scope_can_access_share(&scope) {
            return HttpResponse::forbidden();
        }
        let base = match &base_rp {
            Some(rp) => safe.abs_path(rp),
            None => safe.path().to_path_buf(),
        };

        let mut results: Vec<Value> = Vec::with_capacity(max_results);
        let rel_base = rel.trim_matches('/');
        let this = self;
        let sc = &scope;
        let truncated = search_dir_filtered(
            &base,
            &base,
            &query,
            max_results,
            &mut results,
            &|p| {
                let p_str = p.to_string_lossy();
                let full = if rel_base.is_empty() {
                    p_str.into_owned()
                } else {
                    format!("{rel_base}/{p_str}")
                };
                match parse_rel(&full) {
                    Ok(Some(rp)) => this.scope_role(sc, Some(&rp)).can_read(),
                    _ => false,
                }
            },
        );

        HttpResponse::ok_json(json!({
            "path":      rel,
            "query":     query,
            "results":   results,
            "truncated": truncated,
        }))
    }

    pub fn handle_thumb(&self, req: &HttpRequest) -> HttpResponse {
        self.handle_preview(req)
    }

    pub fn handle_detect(&self, req: &HttpRequest) -> HttpResponse {
        let scope = match self.resolve_scope(req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let root = scope.root.clone();

        let rel = match query_param(&req.query, "path") {
            Some(p) => p,
            None => return HttpResponse::bad_request("path required"),
        };

        let safe = match open_safe_root(&root) {
            Ok(s) => s,
            Err(e) => return HttpResponse::bad_request(e),
        };
        let rp = match resolve_rel(&safe, &rel) {
            Ok(Some(rp)) => rp,
            Ok(None) => return HttpResponse::not_found(format!("{rel} not found")),
            Err(e) => return HttpResponse::bad_request(e),
        };
        if let Err(resp) = self.check_read(&scope, Some(&rp)) {
            return resp;
        }
        let meta = match safe.metadata(&rp) {
            Ok(Some(m)) => m,
            Ok(None) => return HttpResponse::not_found(format!("{rel} not found")),
            Err(e) => return HttpResponse::internal_error(e.to_string()),
        };
        let abs = safe.abs_path(&rp);

        let is_dir = meta.is_dir();
        // Non-blocking: for dirs `size`/`total_size` come from the fast
        // cache-hit path only (fingerprint match, any age — never
        // `size_pending` on a matching entry). On miss report zeros +
        // `size_pending: true` (frontend polls `ls` until the background
        // fill lands) and spawn a detached single-dir fill. On a stale
        // (TTL-expired) hit serve the cached totals immediately with
        // `size_pending: false` and spawn a background refresh.
        // `file_count` likewise 0 while pending; truly-empty dirs report
        // `size_pending: false`.
        let (size, total_size, file_count, size_pending) = if is_dir {
            match cached_dir_size_fast(&abs, &self.dir_size_cache) {
                Some((bytes, count)) => {
                    if dir_size_cache_is_stale(&abs, &self.dir_size_cache) {
                        let cache = Arc::clone(&self.dir_size_cache);
                        let p = abs.clone();
                        std::thread::Builder::new()
                            .name("filebrowser-dirsize-fill".into())
                            .spawn(move || {
                                if dir_size_cache_is_stale(&p, &cache)
                                    && cached_dir_size_fast(&p, &cache).is_some()
                                {
                                    scan_tree_into_cache(&p, &cache, None);
                                }
                            })
                            .ok();
                    }
                    (bytes, bytes, count, false)
                }
                None => {
                    let cache = Arc::clone(&self.dir_size_cache);
                    let p = abs.clone();
                    std::thread::Builder::new()
                        .name("filebrowser-dirsize-fill".into())
                        .spawn(move || {
                            if cached_dir_size_fast(&p, &cache).is_none() {
                                scan_tree_into_cache(&p, &cache, None);
                            }
                        })
                        .ok();
                    (0, 0, 0, true)
                }
            }
        } else {
            let s = meta.size;
            (s, s, 1, false)
        };
        let by_extension = is_text_file(&rel);
        let by_content = if is_dir { false } else { sniff_safe(&safe, &rp) };
        let is_text = by_extension || by_content;
        let language = monaco_language(&rel);

        HttpResponse::ok_json(json!({
            "is_text":      is_text,
            "by_extension": by_extension,
            "by_content":   by_content,
            "language":     language,
            "size":         size,
            "total_size":   total_size,
            "file_count":   file_count,
            "size_pending": size_pending,
            "is_dir":       is_dir,
        }))
    }

    fn trash_scope_and_manager(
        &self,
        req: &HttpRequest,
    ) -> Result<(RequestScope, Arc<bytehive_core::TrashManager>), HttpResponse> {
        let scope = self.resolve_scope(req)?;
        let share_id = self.scope_share_id(&scope);
        let manager = self
            .trash_manager_for_share(&share_id, &scope.root)
            .ok_or_else(|| HttpResponse::internal_error("not running"))?;
        Ok((scope, manager))
    }

    pub fn handle_trash_list(&self, req: &HttpRequest) -> HttpResponse {
        let (scope, manager) = match self.trash_scope_and_manager(req) {
            Ok(v) => v,
            Err(r) => return r,
        };
        let is_privileged = self.scope_is_owner_or_admin(&scope);
        let entries: Vec<_> = manager
            .list_trash()
            .into_iter()
            .filter(|e| {
                if is_privileged {
                    return true;
                }
                // Only editors see trash entries; viewers see nothing.
                match RelPath::new(&e.original_path) {
                    Ok(rp) => self.scope_role(&scope, Some(&rp)).can_write(),
                    Err(_) => false,
                }
            })
            .map(|e| {
                json!({
                    "id":            e.id,
                    "original_path": e.original_path,
                    "deleted_at_ms": e.deleted_at_ms,
                    "size":          e.size,
                    "is_dir":        e.is_dir,
                    "deleted_by":    e.deleted_by,
                })
            })
            .collect();
        HttpResponse::ok_json(json!({ "entries": entries }))
    }

    pub fn handle_trash_restore(&self, id: &str, req: &HttpRequest) -> HttpResponse {
        let (scope, manager) = match self.trash_scope_and_manager(req) {
            Ok(v) => v,
            Err(r) => return r,
        };
        let entry_info = manager
            .list_trash()
            .iter()
            .find(|e| e.id == id)
            .map(|e| (e.original_path.clone(), e.is_dir));
        let original: Option<std::path::PathBuf> =
            entry_info.as_ref().map(|(p, _)| p.clone());
        let is_dir = entry_info.as_ref().map(|(_, d)| *d).unwrap_or(false);
        let dest: Option<std::path::PathBuf> = req.json().ok().and_then(|v: Value| {
            v.get("dest")
                .and_then(|d| d.as_str())
                .filter(|s| !s.is_empty())
                .map(std::path::PathBuf::from)
        });
        let original_rp: Option<RelPath> = match &entry_info {
            Some((original_path, _)) => match RelPath::new(original_path) {
                Ok(rp) => Some(rp),
                Err(_) => return HttpResponse::forbidden(),
            },
            None => None,
        };
        let dest_rp: Option<RelPath> = if let Some(dest_path) = &dest {
            // Absolute destinations inside the share root are checked as
            // root-relative paths (core later rejects the absolute form with
            // 400); absolute paths outside the root are forbidden.
            let rel_dest = if let Ok(stripped) = dest_path.strip_prefix(&scope.root) {
                stripped.to_path_buf()
            } else if dest_path.is_relative() {
                dest_path.clone()
            } else {
                return HttpResponse::forbidden();
            };
            match RelPath::new(&rel_dest) {
                Ok(rp) if !rp.as_path().as_os_str().is_empty() => Some(rp),
                _ => return HttpResponse::forbidden(),
            }
        } else {
            None
        };
        let share_id = self.scope_share_id(&scope);
        let mut lock_keys: Vec<String> = Vec::new();
        if let Some(rp) = &original_rp {
            lock_keys.push(Self::path_lock_key(&share_id, rp));
        }
        if let Some(rp) = &dest_rp {
            lock_keys.push(Self::path_lock_key(&share_id, rp));
        }
        self.with_path_locks(&lock_keys, || {
            if let Some(rp) = &original_rp {
                if let Err(resp) = self.check_write(&scope, Some(rp), is_dir) {
                    return resp;
                }
            }
            if let Some(rp) = &dest_rp {
                if let Err(resp) = self.check_write(&scope, Some(rp), is_dir) {
                    return resp;
                }
            }
            match manager.restore_entry_with_dest(id, dest.as_deref()) {
                Ok(restored) => {
                    if let Some(prefix) = original.as_ref() {
                        bytehive_core::clear_ledger_covering(
                            &scope.root,
                            std::slice::from_ref(prefix),
                        );
                    }
                    // Restored file/dir changes its parent + ancestors.
                    invalidate_dir_cache(
                        &self.dir_size_cache,
                        &cache_key(&scope.root, &restored),
                    );
                    let restored_str = restored.to_string_lossy().into_owned();
                    self.emit_file_op(
                        &scope,
                        "filebrowser.restore",
                        json!({"path": restored_str}),
                        &format!("path={restored_str}"),
                    );
                    HttpResponse::ok_json(json!({ "ok": true, "path": restored }))
                }
                Err(bytehive_core::TrashRestoreError::DestinationExists(p)) => {
                    HttpResponse::conflict(format!("destination already exists: {p:?}"))
                }
                Err(e) => HttpResponse::bad_request(e.to_string()),
            }
        })
    }

    pub fn handle_trash_purge_entry(&self, id: &str, req: &HttpRequest) -> HttpResponse {
        let (scope, manager) = match self.trash_scope_and_manager(req) {
            Ok(v) => v,
            Err(r) => return r,
        };
        let prefix: Option<std::path::PathBuf> = manager
            .list_trash()
            .iter()
            .find(|e| e.id == id)
            .map(|e| e.original_path.clone());
        if !self.scope_is_owner_or_admin(&scope) {
            let allowed = prefix
                .as_ref()
                .and_then(|p| RelPath::new(p).ok())
                .map(|rp| self.scope_role(&scope, Some(&rp)).can_write())
                .unwrap_or(false);
            if !allowed {
                return HttpResponse::forbidden();
            }
        }
        match manager.purge_entry(id) {
            Ok(()) => {
                if let Some(p) = prefix {
                    bytehive_core::clear_ledger_covering(&scope.root, &[p]);
                }
                HttpResponse::ok_json(json!({ "ok": true }))
            }
            Err(e) => HttpResponse::not_found(e),
        }
    }

    pub fn handle_trash_empty(&self, req: &HttpRequest) -> HttpResponse {
        let (scope, manager) = match self.trash_scope_and_manager(req) {
            Ok(v) => v,
            Err(r) => return r,
        };
        if !self.scope_is_owner_or_admin(&scope) {
            return HttpResponse::forbidden();
        }
        let prefixes: Vec<std::path::PathBuf> = manager
            .list_trash()
            .into_iter()
            .map(|e| e.original_path)
            .collect();
        let count = manager.empty();
        if !prefixes.is_empty() {
            bytehive_core::clear_ledger_covering(&scope.root, &prefixes);
        }
        HttpResponse::ok_json(json!({ "ok": true, "purged": count }))
    }

    pub fn handle_trash_purge_expired(&self, req: &HttpRequest) -> HttpResponse {
        let (scope, manager) = match self.trash_scope_and_manager(req) {
            Ok(v) => v,
            Err(r) => return r,
        };
        if !self.scope_is_owner_or_admin(&scope) {
            return HttpResponse::forbidden();
        }
        let before = manager.list_trash();
        let count = manager.purge_expired();
        if count > 0 {
            let after_ids: std::collections::HashSet<String> = manager
                .list_trash()
                .into_iter()
                .map(|e| e.id)
                .collect();
            let purged: Vec<std::path::PathBuf> = before
                .into_iter()
                .filter(|e| !after_ids.contains(&e.id))
                .map(|e| e.original_path)
                .collect();
            if !purged.is_empty() {
                bytehive_core::clear_ledger_covering(&scope.root, &purged);
            }
        }
        HttpResponse::ok_json(json!({ "ok": true, "purged": count }))
    }
}
