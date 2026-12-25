use crate::app::{share_accessible, NotesApp, NotesState};
use crate::fs_util::{
    full_base_rel, full_rel, hash_content, lock_key, note_rel_from_name, now_ms, parse_dir_rel,
    parse_note_rel, safe_kind, walk_notes, WalkEntry,
};
use bytehive_core::safefs::{EntryKind, RelPath, SafeRoot};
use bytehive_core::users::AuthContext;
use bytehive_core::{HttpRequest, HttpResponse, ShareDef, TrashManager};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io;
use std::path::PathBuf;

/// Maximum number of search results returned by `/api/notes/search`.
pub const MAX_SEARCH_RESULTS: usize = 100;

pub(crate) fn json_status(status: u16, value: Value) -> HttpResponse {
    HttpResponse {
        status,
        content_type: "application/json; charset=utf-8".into(),
        headers: HashMap::new(),
        body: serde_json::to_vec(&value).unwrap_or_default(),
        stream: None,
    }
}

fn forbidden() -> HttpResponse {
    json_status(403, json!({ "error": "forbidden" }))
}

pub(crate) fn conflict_note(current_content: String, current_hash: String) -> HttpResponse {
    json_status(
        409,
        json!({
            "error": "conflict",
            "current_content": current_content,
            "current_hash": current_hash,
        }),
    )
}

pub(crate) fn payload_too_large(msg: String) -> HttpResponse {
    json_status(413, json!({ "error": msg }))
}

fn map_io(e: io::Error) -> HttpResponse {
    match e.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => {
            HttpResponse::not_found("not found")
        }
        io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData => {
            HttpResponse::bad_request(e.to_string())
        }
        io::ErrorKind::PermissionDenied => forbidden(),
        _ if e.raw_os_error() == Some(40) /* ELOOP */ => HttpResponse::not_found("not found"),
        _ => HttpResponse::internal_error(e.to_string()),
    }
}

/// Query parameter decoding (shared style with filebrowser).
pub fn query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        let mut parts = pair.splitn(2, '=');
        let k = parts.next().unwrap_or("");
        if k == key {
            return Some(percent_decode(parts.next().unwrap_or("")));
        }
    }
    None
}

/// Query parameter decoding: shared percent-decoding plus form-style `+` as
/// space (kept as a thin wrapper over `bytehive_core::http::percent_decode`).
pub fn percent_decode(s: &str) -> String {
    bytehive_core::http::percent_decode(&s.replace('+', " "))
}

struct ReqCtx {
    state: NotesState,
    auth: AuthContext,
    share: ShareDef,
    safe: SafeRoot,
}

fn request_ctx(
    app: &NotesApp,
    _req: &HttpRequest,
    auth: &AuthContext,
) -> Result<ReqCtx, HttpResponse> {
    let state = app.snapshot()?;
    let share = NotesApp::resolve_share(&state, auth)?;
    let safe = NotesApp::open_share_root(&share)?;
    Ok(ReqCtx {
        state,
        auth: auth.clone(),
        share,
        safe,
    })
}

/// True when the caller can read `base` directly or has a readable grant on
/// some descendant of `base` (so containers leading to shared notes remain
/// listable while every returned entry is still role-filtered).
fn has_read_under(
    state: &NotesState,
    auth: &AuthContext,
    share: &ShareDef,
    base: Option<&RelPath>,
) -> bool {
    let store = &state.share_store;
    let Some(base) = base else {
        return share_accessible(store, auth, share);
    };
    if store.role_at(auth, &share.id, base).can_read() {
        return true;
    }
    for (prefix, role) in store.regions_for(auth, &share.id) {
        if !role.can_read() || prefix.is_empty() {
            continue;
        }
        if let Ok(rp) = RelPath::parse(&prefix) {
            if rp.starts_with(base) {
                return true;
            }
        }
    }
    false
}

fn entry_json(entry: &WalkEntry) -> Value {
    let name = entry.rel.file_name().to_string_lossy().into_owned();
    let is_dir = entry.kind == EntryKind::Dir;
    let title = if is_dir {
        name.clone()
    } else {
        name.strip_suffix(".md").unwrap_or(&name).to_string()
    };
    let size = entry.meta.as_ref().map(|m| m.size).unwrap_or(0);
    let modified_ms = entry.meta.as_ref().map(|m| m.modified_ms).unwrap_or(0);
    json!({
        "name": name,
        "title": title,
        "path": entry.rel.to_string_lossy(),
        "is_dir": is_dir,
        "size": size,
        "mtime": modified_ms / 1000,
        "modified_ms": modified_ms,
    })
}

impl NotesApp {
    pub fn handle_list(&self, req: &HttpRequest, auth: &AuthContext) -> HttpResponse {
        match self.snapshot() {
            Ok(state) if state.config.target_share().is_none() => {
                return crate::local::handle_list(self, &state, req, auth)
            }
            Err(r) => return r,
            Ok(_) => {}
        }
        let ctx = match request_ctx(self, req, auth) {
            Ok(c) => c,
            Err(r) => return r,
        };
        let prefix_raw = query_param(&req.query, "prefix").unwrap_or_default();
        let prefix = match parse_dir_rel(&prefix_raw) {
            Ok(p) => p,
            Err(e) => return HttpResponse::bad_request(e.to_string()),
        };
        let base_full = full_base_rel(ctx.state.folder.as_ref(), prefix.as_ref());
        if !has_read_under(&ctx.state, &ctx.auth, &ctx.share, base_full.as_ref()) {
            return forbidden();
        }

        // Determine whether the prefix points at an existing directory; a
        // non-existent/partial prefix acts as a string prefix filter over the
        // (recursive) notes tree.
        let prefix_is_dir = match (&prefix, &base_full) {
            (Some(_), Some(full)) => match safe_kind(&ctx.safe, full) {
                Ok(Some(EntryKind::Dir)) => true,
                Ok(Some(EntryKind::Symlink)) => return HttpResponse::not_found("not found"),
                Ok(_) => false,
                Err(e) => return map_io(e),
            },
            _ => true,
        };

        let walked = match walk_notes(&ctx.safe, ctx.state.folder.as_ref()) {
            Ok(w) => w,
            Err(e) => return map_io(e),
        };

        let mut entries: Vec<Value> = Vec::new();
        for entry in &walked {
            if let Some(p) = &prefix {
                if prefix_is_dir {
                    if !(entry.rel.starts_with(p) && entry.rel != *p) {
                        continue;
                    }
                } else if !entry.rel.starts_with(p) {
                    continue;
                }
            }
            let readable = match entry.kind {
                EntryKind::Dir => {
                    has_read_under(&ctx.state, &ctx.auth, &ctx.share, Some(&entry.full))
                }
                EntryKind::File => {
                    NotesApp::role_at(&ctx.state, &ctx.auth, &ctx.share.id, &entry.full).can_read()
                }
                _ => false,
            };
            if !readable {
                continue;
            }
            entries.push(entry_json(entry));
        }

        entries.sort_by(|a, b| {
            let ad = a["is_dir"].as_bool().unwrap_or(false);
            let bd = b["is_dir"].as_bool().unwrap_or(false);
            bd.cmp(&ad).then_with(|| {
                a["path"]
                    .as_str()
                    .unwrap_or("")
                    .cmp(b["path"].as_str().unwrap_or(""))
            })
        });

        let notes = entries.clone();
        HttpResponse::ok_json(json!({
            "prefix": prefix_raw,
            "entries": entries,
            "notes": notes,
        }))
    }

    pub fn handle_read(&self, req: &HttpRequest, auth: &AuthContext) -> HttpResponse {
        match self.snapshot() {
            Ok(state) if state.config.target_share().is_none() => {
                return crate::local::handle_read(self, &state, req, auth)
            }
            Err(r) => return r,
            Ok(_) => {}
        }
        let ctx = match request_ctx(self, req, auth) {
            Ok(c) => c,
            Err(r) => return r,
        };
        let path_raw = match query_param(&req.query, "path") {
            Some(p) => p,
            None => return HttpResponse::bad_request("path required"),
        };
        let rel = match parse_note_rel(&path_raw) {
            Ok(r) => r,
            Err(e) => return HttpResponse::bad_request(e.to_string()),
        };
        let full = full_rel(ctx.state.folder.as_ref(), &rel);
        let role = NotesApp::role_at(&ctx.state, &ctx.auth, &ctx.share.id, &full);
        if !role.can_read() {
            return forbidden();
        }

        let kind = match safe_kind(&ctx.safe, &full) {
            Ok(k) => k,
            Err(e) => return map_io(e),
        };
        match kind {
            None | Some(EntryKind::Symlink) => {
                return HttpResponse::not_found("note not found")
            }
            Some(EntryKind::Dir) => return HttpResponse::bad_request("not a file"),
            Some(EntryKind::Other) => return HttpResponse::not_found("note not found"),
            Some(EntryKind::File) => {}
        }
        let meta = match ctx.safe.metadata(&full) {
            Ok(Some(m)) => m,
            Ok(None) => return HttpResponse::not_found("note not found"),
            Err(e) => return map_io(e),
        };
        let bytes = match ctx.safe.read(&full) {
            Ok(b) => b,
            Err(e) => return map_io(e),
        };
        let content = String::from_utf8_lossy(&bytes).into_owned();
        let hash = hash_content(&bytes);
        HttpResponse::ok_json(json!({
            "path": rel.to_string_lossy(),
            "content": content,
            "hash": hash,
            "size": bytes.len() as u64,
            "modified_ms": meta.modified_ms,
            "editable": role.can_write(),
            "role": role.as_str(),
        }))
    }

    pub fn handle_write(&self, req: &HttpRequest, auth: &AuthContext) -> HttpResponse {
        match self.snapshot() {
            Ok(state) if state.config.target_share().is_none() => {
                return crate::local::handle_write(self, &state, req, auth)
            }
            Err(r) => return r,
            Ok(_) => {}
        }
        #[derive(Deserialize)]
        struct WriteBody {
            path: String,
            content: String,
            #[serde(default)]
            base_hash: Option<String>,
            #[serde(default)]
            action_ms: Option<u64>,
        }
        let body: WriteBody = match serde_json::from_slice(&req.body) {
            Ok(b) => b,
            Err(_) => {
                return HttpResponse::bad_request(
                    "expected JSON {path, content, base_hash?, action_ms?}",
                )
            }
        };
        let rel = match parse_note_rel(&body.path) {
            Ok(r) => r,
            Err(e) => return HttpResponse::bad_request(e.to_string()),
        };
        let ctx = match request_ctx(self, req, auth) {
            Ok(c) => c,
            Err(r) => return r,
        };
        let full = full_rel(ctx.state.folder.as_ref(), &rel);
        let role = NotesApp::role_at(&ctx.state, &ctx.auth, &ctx.share.id, &full);
        if !role.can_write() {
            return forbidden();
        }

        let content_bytes = body.content.as_bytes();
        let size = content_bytes.len() as u64;
        if size > ctx.state.max_note_bytes {
            return payload_too_large(format!(
                "note exceeds maximum size of {} bytes",
                ctx.state.max_note_bytes
            ));
        }

        let action_ms = body.action_ms.unwrap_or_else(now_ms);
        let base_hash = body
            .base_hash
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase());

        // Serialise concurrent writes to the same note path.
        let path_lock = self.path_lock_for(&ctx.share.id, &full);
        let _guard = path_lock.lock();

        // Inspect the note's current state (never follow symlinks).
        let kind = match safe_kind(&ctx.safe, &full) {
            Ok(k) => k,
            Err(e) => return map_io(e),
        };
        match kind {
            Some(EntryKind::Symlink) => return HttpResponse::not_found("not found"),
            Some(EntryKind::Dir) => return HttpResponse::bad_request("is a directory"),
            Some(EntryKind::Other) => return HttpResponse::not_found("not found"),
            _ => {}
        }
        let exists = matches!(kind, Some(EntryKind::File));

        // Ensure the parent directory exists. Creating directories requires
        // editor permission on the parent folder path.
        if let Some(parent) = full.parent() {
            let parent_kind = match safe_kind(&ctx.safe, &parent) {
                Ok(k) => k,
                Err(e) => return map_io(e),
            };
            match parent_kind {
                Some(EntryKind::Dir) => {}
                Some(EntryKind::Symlink) => return HttpResponse::not_found("not found"),
                Some(_) => return HttpResponse::not_found("parent is not a directory"),
                None => {
                    let parent_role =
                        NotesApp::role_at(&ctx.state, &ctx.auth, &ctx.share.id, &parent);
                    if !parent_role.can_write() {
                        return forbidden();
                    }
                    if let Err(e) = ctx.safe.create_dir_all(&parent) {
                        return map_io(e);
                    }
                }
            }
        }

        let path_str = rel.to_string_lossy();
        let share_path = full.to_string_lossy();
        if exists {
            let current_bytes = match ctx.safe.read(&full) {
                Ok(b) => b,
                Err(e) => return map_io(e),
            };
            let current_hash = hash_content(&current_bytes);
            let Some(base) = base_hash else {
                return conflict_note(
                    String::from_utf8_lossy(&current_bytes).into_owned(),
                    current_hash,
                );
            };
            if base != current_hash {
                return conflict_note(
                    String::from_utf8_lossy(&current_bytes).into_owned(),
                    current_hash,
                );
            }
            if let Err(e) = ctx.safe.write_atomic(&full, content_bytes) {
                return map_io(e);
            }
            let hash = hash_content(content_bytes);
            let payload = json!({
                "share_id": ctx.share.id,
                "path": path_str,
                "share_path": share_path,
                "hash": hash,
                "size": size,
                "action_ms": action_ms,
                "user": ctx.auth.username,
            });
            NotesApp::publish_bus(&ctx.state, "notes.updated", payload);
            HttpResponse::ok_json(json!({
                "ok": true,
                "path": path_str,
                "hash": hash,
                "size": size,
                "action_ms": action_ms,
                "created": false,
            }))
        } else {
            if base_hash.is_some() {
                // Base hash supplied but the note no longer exists: stale.
                return conflict_note(String::new(), String::new());
            }
            match ctx.safe.create_new(&full, content_bytes) {
                Ok(()) => {
                    let hash = hash_content(content_bytes);
                    let payload = json!({
                        "share_id": ctx.share.id,
                        "path": path_str,
                        "share_path": share_path,
                        "hash": hash,
                        "size": size,
                        "action_ms": action_ms,
                        "user": ctx.auth.username,
                    });
                    NotesApp::publish_bus(&ctx.state, "notes.created", payload);
                    HttpResponse::ok_json(json!({
                        "ok": true,
                        "path": path_str,
                        "hash": hash,
                        "size": size,
                        "action_ms": action_ms,
                        "created": true,
                    }))
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    // External racer created the file between our stat and
                    // create_new: return the current state as a conflict.
                    match ctx.safe.read(&full) {
                        Ok(bytes) => {
                            let current_hash = hash_content(&bytes);
                            conflict_note(
                                String::from_utf8_lossy(&bytes).into_owned(),
                                current_hash,
                            )
                        }
                        Err(_) => conflict_note(String::new(), String::new()),
                    }
                }
                Err(e) => map_io(e),
            }
        }
    }

    pub fn handle_delete(&self, req: &HttpRequest, auth: &AuthContext) -> HttpResponse {
        match self.snapshot() {
            Ok(state) if state.config.target_share().is_none() => {
                return crate::local::handle_delete(self, &state, req, auth)
            }
            Err(r) => return r,
            Ok(_) => {}
        }
        let ctx = match request_ctx(self, req, auth) {
            Ok(c) => c,
            Err(r) => return r,
        };
        let path_raw = match query_param(&req.query, "path") {
            Some(p) => p,
            None => return HttpResponse::bad_request("path required"),
        };
        let rel = match parse_note_rel(&path_raw) {
            Ok(r) => r,
            Err(e) => return HttpResponse::bad_request(e.to_string()),
        };
        let full = full_rel(ctx.state.folder.as_ref(), &rel);
        let role = NotesApp::role_at(&ctx.state, &ctx.auth, &ctx.share.id, &full);
        if !role.can_write() {
            return forbidden();
        }
        let path_lock = self.path_lock_for(&ctx.share.id, &full);
        let _guard = path_lock.lock();

        match safe_kind(&ctx.safe, &full) {
            Ok(Some(EntryKind::File)) => {}
            Ok(Some(EntryKind::Symlink)) | Ok(None) => {
                return HttpResponse::not_found("note not found")
            }
            Ok(Some(EntryKind::Dir)) => return HttpResponse::bad_request("is a directory"),
            Ok(Some(EntryKind::Other)) => return HttpResponse::not_found("note not found"),
            Err(e) => return map_io(e),
        }
        let trash = TrashManager::new(PathBuf::from(&ctx.share.path), None);
        let deleted_by = if ctx.auth.username.trim().is_empty() {
            "notes"
        } else {
            ctx.auth.username.as_str()
        };
        if let Err(e) = trash.move_to_trash_rel(full.as_path(), deleted_by) {
            return HttpResponse::internal_error(e);
        }
        let full_share_path = full.to_string_lossy();
        if let Err(e) = ctx
            .state
            .share_store
            .revoke_prefixes(&ctx.share.id, &[full_share_path.clone()])
        {
            log::error!(
                "notes: failed to revoke ACL grants after delete share_id={} path={}: {}",
                ctx.share.id,
                full_share_path,
                e
            );
            // Put the note back so the filesystem and ACL state stay
            // consistent; revoke_prefixes leaves grants unchanged on error.
            let restore_id = trash
                .list_trash()
                .into_iter()
                .rev()
                .find(|entry| entry.original_path.as_path() == full.as_path())
                .map(|entry| entry.id);
            match restore_id {
                Some(id) => match trash.restore_entry(&id) {
                    Ok(()) => log::warn!(
                        "notes: restored deleted note after ACL failure share_id={} path={}",
                        ctx.share.id,
                        full_share_path
                    ),
                    Err(re) => log::error!(
                        "CRITICAL notes: failed to restore note after ACL failure share_id={} path={} trash_id={}: {}",
                        ctx.share.id,
                        full_share_path,
                        id,
                        re
                    ),
                },
                None => log::error!(
                    "CRITICAL notes: no trash entry found to restore after ACL failure share_id={} path={}",
                    ctx.share.id,
                    full_share_path
                ),
            }
            return HttpResponse::internal_error(format!("failed to revoke share grants: {e}"));
        }
        let path_str = rel.to_string_lossy();
        NotesApp::publish_bus(
            &ctx.state,
            "notes.deleted",
            json!({
                "share_id": ctx.share.id,
                "path": path_str,
                "share_path": full.to_string_lossy(),
                "user": ctx.auth.username,
            }),
        );
        HttpResponse::ok_json(json!({ "ok": true, "path": path_str }))
    }

    pub fn handle_rename(&self, req: &HttpRequest, auth: &AuthContext) -> HttpResponse {
        match self.snapshot() {
            Ok(state) if state.config.target_share().is_none() => {
                return crate::local::handle_rename(self, &state, req, auth)
            }
            Err(r) => return r,
            Ok(_) => {}
        }
        #[derive(Deserialize)]
        struct RenameBody {
            path: String,
            name: String,
            #[serde(default)]
            action_ms: Option<u64>,
        }
        let body: RenameBody = match serde_json::from_slice(&req.body) {
            Ok(b) => b,
            Err(_) => {
                return HttpResponse::bad_request("expected JSON {path, name, action_ms?}")
            }
        };
        let old_rel = match parse_note_rel(&body.path) {
            Ok(r) => r,
            Err(e) => return HttpResponse::bad_request(e.to_string()),
        };
        let new_rel = match note_rel_from_name(old_rel.parent().as_ref(), &body.name) {
            Ok(r) => r,
            Err(e) => return HttpResponse::bad_request(e.to_string()),
        };
        let ctx = match request_ctx(self, req, auth) {
            Ok(c) => c,
            Err(r) => return r,
        };
        let old_full = full_rel(ctx.state.folder.as_ref(), &old_rel);
        let new_full = full_rel(ctx.state.folder.as_ref(), &new_rel);
        let old_role = NotesApp::role_at(&ctx.state, &ctx.auth, &ctx.share.id, &old_full);
        if !old_role.can_write() {
            return forbidden();
        }
        let new_role = NotesApp::role_at(&ctx.state, &ctx.auth, &ctx.share.id, &new_full);
        if !new_role.can_write() {
            return forbidden();
        }

        let action_ms = body.action_ms.unwrap_or_else(now_ms);
        let old_path_str = old_rel.to_string_lossy();
        let new_path_str = new_rel.to_string_lossy();
        let old_share_path = old_full.to_string_lossy();
        let new_share_path = new_full.to_string_lossy();
        let new_name = new_rel.file_name().to_string_lossy().into_owned();
        let new_title = new_name
            .strip_suffix(".md")
            .unwrap_or(&new_name)
            .to_string();

        // Renaming to the same path is an idempotent no-op: do not touch disk
        // or publish an event.
        if old_rel == new_rel {
            return HttpResponse::ok_json(json!({
                "ok": true,
                "old_path": old_path_str,
                "path": new_path_str,
                "name": new_name,
                "title": new_title,
                "action_ms": action_ms,
            }));
        }

        // Serialise concurrent writes/renames on both paths; always lock in
        // deterministic key order to avoid deadlocks.
        let old_key = lock_key(&ctx.share.id, &old_full);
        let new_key = lock_key(&ctx.share.id, &new_full);
        let (first, second) = if old_key <= new_key {
            (
                self.path_lock_for(&ctx.share.id, &old_full),
                self.path_lock_for(&ctx.share.id, &new_full),
            )
        } else {
            (
                self.path_lock_for(&ctx.share.id, &new_full),
                self.path_lock_for(&ctx.share.id, &old_full),
            )
        };
        let _guard_first = first.lock();
        let _guard_second = second.lock();

        match safe_kind(&ctx.safe, &old_full) {
            Ok(Some(EntryKind::File)) => {}
            Ok(Some(EntryKind::Symlink)) | Ok(None) => {
                return HttpResponse::not_found("note not found")
            }
            Ok(Some(EntryKind::Dir)) => return HttpResponse::bad_request("is a directory"),
            Ok(Some(EntryKind::Other)) => return HttpResponse::not_found("note not found"),
            Err(e) => return map_io(e),
        }
        if let Err(e) = ctx.safe.rename_noreplace(&old_full, &new_full) {
            if e.kind() == io::ErrorKind::AlreadyExists {
                return json_status(409, json!({ "error": "name taken" }));
            }
            return map_io(e);
        }
        if let Err(e) = ctx.state.share_store.rename_prefixes(
            &ctx.share.id,
            &old_share_path,
            &new_share_path,
        ) {
            log::error!(
                "notes: failed to move ACL grants after rename share_id={} from={} to={}: {}",
                ctx.share.id,
                old_share_path,
                new_share_path,
                e
            );
            // Roll the file back so the path and unchanged grants stay
            // consistent; rename_prefixes leaves grants unchanged on error.
            if let Err(re) = ctx.safe.rename_noreplace(&new_full, &old_full) {
                log::error!(
                    "CRITICAL notes: failed to roll back rename after ACL failure share_id={} from={} to={}: {}",
                    ctx.share.id,
                    old_share_path,
                    new_share_path,
                    re
                );
            } else {
                log::warn!(
                    "notes: rolled back rename after ACL failure share_id={} from={} to={}",
                    ctx.share.id,
                    old_share_path,
                    new_share_path
                );
            }
            return HttpResponse::internal_error(format!("failed to update share grants: {e}"));
        }

        NotesApp::publish_bus(
            &ctx.state,
            "notes.renamed",
            json!({
                "share_id": ctx.share.id,
                "path": new_path_str,
                "old_path": old_path_str,
                "share_path": new_share_path,
                "old_share_path": old_share_path,
                "action_ms": action_ms,
                "user": ctx.auth.username,
            }),
        );
        HttpResponse::ok_json(json!({
            "ok": true,
            "old_path": old_path_str,
            "path": new_path_str,
            "name": new_name,
            "title": new_title,
            "action_ms": action_ms,
        }))
    }

    pub fn handle_mkdir(&self, req: &HttpRequest, auth: &AuthContext) -> HttpResponse {
        match self.snapshot() {
            Ok(state) if state.config.target_share().is_none() => {
                return crate::local::handle_mkdir(self, &state, req, auth)
            }
            Err(r) => return r,
            Ok(_) => {}
        }
        #[derive(Deserialize)]
        struct MkdirBody {
            path: String,
        }
        let body: MkdirBody = match serde_json::from_slice(&req.body) {
            Ok(b) => b,
            Err(_) => return HttpResponse::bad_request("expected JSON {path}"),
        };
        let dir_rel = match parse_dir_rel(&body.path) {
            Ok(Some(r)) => r,
            Ok(None) => return HttpResponse::bad_request("path required"),
            Err(e) => return HttpResponse::bad_request(e.to_string()),
        };
        let ctx = match request_ctx(self, req, auth) {
            Ok(c) => c,
            Err(r) => return r,
        };
        let target = full_rel(ctx.state.folder.as_ref(), &dir_rel);
        let target_role = NotesApp::role_at(&ctx.state, &ctx.auth, &ctx.share.id, &target);
        if !target_role.can_write() {
            return forbidden();
        }
        if let Some(parent) = target.parent() {
            let parent_role = NotesApp::role_at(&ctx.state, &ctx.auth, &ctx.share.id, &parent);
            if !parent_role.can_write() {
                return forbidden();
            }
        }
        let path_lock = self.path_lock_for(&ctx.share.id, &target);
        let _guard = path_lock.lock();
        if let Err(e) = ctx.safe.create_dir_all(&target) {
            return map_io(e);
        }
        HttpResponse::ok_json(json!({ "ok": true, "path": dir_rel.to_string_lossy() }))
    }

    pub fn handle_search(&self, req: &HttpRequest, auth: &AuthContext) -> HttpResponse {
        match self.snapshot() {
            Ok(state) if state.config.target_share().is_none() => {
                return crate::local::handle_search(self, &state, req, auth)
            }
            Err(r) => return r,
            Ok(_) => {}
        }
        let ctx = match request_ctx(self, req, auth) {
            Ok(c) => c,
            Err(r) => return r,
        };
        let query = match query_param(&req.query, "q") {
            Some(q) if !q.trim().is_empty() => q,
            _ => return HttpResponse::bad_request("q required"),
        };
        let folder_full = ctx.state.folder.clone();
        if !has_read_under(&ctx.state, &ctx.auth, &ctx.share, folder_full.as_ref()) {
            return forbidden();
        }
        let needle = query.to_lowercase();
        let walked = match walk_notes(&ctx.safe, ctx.state.folder.as_ref()) {
            Ok(w) => w,
            Err(e) => return map_io(e),
        };
        let mut results: Vec<Value> = Vec::new();
        let mut truncated = false;
        for entry in &walked {
            if entry.kind != EntryKind::File {
                continue;
            }
            let role = NotesApp::role_at(&ctx.state, &ctx.auth, &ctx.share.id, &entry.full);
            if !role.can_read() {
                continue;
            }
            let rel_str = entry.rel.to_string_lossy();
            let name_match = rel_str.to_lowercase().contains(&needle);
            let mut matched = name_match;
            if !matched {
                if let Ok(bytes) = ctx.safe.read(&entry.full) {
                    if String::from_utf8_lossy(&bytes)
                        .to_lowercase()
                        .contains(&needle)
                    {
                        matched = true;
                    }
                }
            }
            if !matched {
                continue;
            }
            if results.len() >= MAX_SEARCH_RESULTS {
                truncated = true;
                break;
            }
            let mut value = entry_json(entry);
            if let Some(obj) = value.as_object_mut() {
                obj.insert(
                    "match".into(),
                    Value::String(if name_match { "name" } else { "content" }.into()),
                );
            }
            results.push(value);
        }
        results.sort_by(|a, b| {
            a["path"]
                .as_str()
                .unwrap_or("")
                .cmp(b["path"].as_str().unwrap_or(""))
        });
        HttpResponse::ok_json(json!({
            "query": query,
            "results": results,
            "truncated": truncated,
        }))
    }
}



#[cfg(test)]
#[path = "../tests/unit/unit_test_handlers.rs"]
mod tests;
