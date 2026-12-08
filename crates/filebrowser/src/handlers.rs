use crate::app::FileBrowserApp;
use crate::crypto::now_ms;
use crate::file_type::{is_text_file, monaco_language, sniff_is_text};
use crate::fs_util::{
    cached_dir_size_fast, copy_dir_all, dir_size_cache_is_stale, invalidate_dir_cache,
    mime_for_file, resolve, scan_tree_into_cache, search_dir, zip_directory, zip_paths,
};
use crate::http_util::{query_param, share_error_page, share_password_page};
use crate::share::Share;
use bytehive_core::{HttpRequest, HttpResponse};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::UNIX_EPOCH;
use uuid::Uuid;

impl FileBrowserApp {
    pub fn handle_status(&self) -> HttpResponse {
        let guard = self.inner.read();
        match guard.as_ref() {
            None => HttpResponse::internal_error("not running"),
            Some(inner) => {
                let share_count = self
                    .shares
                    .read()
                    .values()
                    .filter(|s| !s.is_expired())
                    .count();
                HttpResponse::ok_json(json!({
                    "root":          inner.root.display().to_string(),
                    "share_count":   share_count,
                    "max_upload_mb": inner.max_upload_bytes / (1024 * 1024),
                    "allow_delete":  inner.allow_delete,
                }))
            }
        }
    }

    pub fn handle_ls(&self, req: &HttpRequest) -> HttpResponse {
        let root = match self.root() {
            Some(r) => r,
            None => return HttpResponse::internal_error("not running"),
        };

        let rel = query_param(&req.query, "path").unwrap_or_default();
        let abs = match resolve(&root, &rel) {
            Ok(p) => p,
            Err(e) => return HttpResponse::bad_request(e),
        };

        if !abs.is_dir() {
            return HttpResponse::bad_request(format!("not a directory: {rel}"));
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
        match std::fs::read_dir(&abs) {
            Err(e) => return HttpResponse::internal_error(e.to_string()),
            Ok(rd) => {
                for entry in rd.flatten() {
                    let name = entry.file_name().to_string_lossy().to_string();
                    // Hide the internal .bh_filesync folder from directory listings
                    if name == ".bh_filesync" {
                        continue;
                    }
                    let meta = entry.metadata().ok();
                    let is_dir = meta.as_ref().map(|m| m.is_dir()).unwrap_or(false);
                    let mtime = meta
                        .as_ref()
                        .and_then(|m| m.modified().ok())
                        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let path = if rel.is_empty() {
                        name.clone()
                    } else {
                        format!("{rel}/{name}")
                    };
                    let (size, total_size, file_count, size_pending) = if is_dir {
                        let abs_child = abs.join(&name);
                        match cached_dir_size_fast(&abs_child, &self.dir_size_cache) {
                            Some((bytes, count)) => {
                                // Fingerprint hit: serve immediately even if
                                // stale; queue an async refresh so external
                                // changes that preserve the fingerprint are
                                // eventually picked up.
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
                        let s = meta.as_ref().map(|m| m.len()).unwrap_or(0);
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
        let root = match self.root() {
            Some(r) => r,
            None => return HttpResponse::internal_error("not running"),
        };

        let rel = match query_param(&req.query, "path") {
            Some(p) => p,
            None => return HttpResponse::bad_request("path required"),
        };

        let abs = match resolve(&root, &rel) {
            Ok(p) => p,
            Err(e) => return HttpResponse::bad_request(e),
        };

        if abs.is_dir() {
            log::info!("handle_download zip dir start path={rel}");
            let start = std::time::Instant::now();
            let resp = zip_directory(&abs, &rel);
            log::info!(
                "handle_download zip dir done path={rel} status={} bytes_out={} elapsed_ms={}",
                resp.status,
                resp.body.len(),
                start.elapsed().as_millis()
            );
            if resp.status >= 500 {
                log::error!(
                    "handle_download zip dir failed path={rel} status={} body={}",
                    resp.status,
                    String::from_utf8_lossy(&resp.body)
                );
            }
            return resp;
        }

        log::info!("handle_download file start path={rel}");
        let start = std::time::Instant::now();
        match std::fs::read(&abs) {
            Err(e) => {
                log::error!(
                    "handle_download file failed path={rel} error={e} elapsed_ms={}",
                    start.elapsed().as_millis()
                );
                HttpResponse::internal_error(e.to_string())
            }
            Ok(bytes) => {
                log::info!(
                    "handle_download file done path={rel} bytes={} elapsed_ms={}",
                    bytes.len(),
                    start.elapsed().as_millis()
                );
                let ct = mime_for_file(&rel);
                let name = abs
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "file".to_string());
                HttpResponse {
                    status: 200,
                    content_type: ct.to_string(),
                    headers: {
                        let mut h = HashMap::with_capacity(1);
                        h.insert(
                            "content-disposition".into(),
                            format!("attachment; filename=\"{}\"", name),
                        );
                        h
                    },
                    body: bytes,
                }
            }
        }
    }

    pub fn handle_upload(&self, req: &HttpRequest) -> HttpResponse {
        let guard = self.inner.read();
        let inner = match guard.as_ref() {
            Some(i) => i,
            None => return HttpResponse::internal_error("not running"),
        };

        if req.body.len() as u64 > inner.max_upload_bytes {
            return HttpResponse::bad_request(format!(
                "file exceeds limit of {} MB",
                inner.max_upload_bytes / (1024 * 1024)
            ));
        }

        let dir = query_param(&req.query, "dir").unwrap_or_default();
        let name = match query_param(&req.query, "name") {
            Some(n) => n,
            None => return HttpResponse::bad_request("name required"),
        };

        if name.contains('/') || name.contains('\\') || name == ".." {
            return HttpResponse::bad_request("invalid filename");
        }

        let target_dir = match resolve(&inner.root, &dir) {
            Ok(p) => p,
            Err(e) => return HttpResponse::bad_request(e),
        };

        if !target_dir.is_dir() {
            if let Err(e) = std::fs::create_dir_all(&target_dir) {
                return HttpResponse::internal_error(e.to_string());
            }
        }

        let dest = target_dir.join(&name);
        match std::fs::write(&dest, &req.body) {
            Ok(()) => {
                // New/overwritten file changes this dir and all ancestors.
                invalidate_dir_cache(&self.dir_size_cache, &dest);
                HttpResponse::ok_json(json!({
                    "ok": true,
                    "path": if dir.is_empty() { name } else { format!("{dir}/{name}") },
                    "size": req.body.len(),
                }))
            }
            Err(e) => HttpResponse::internal_error(e.to_string()),
        }
    }

    pub fn handle_mkdir(&self, req: &HttpRequest) -> HttpResponse {
        let root = match self.root() {
            Some(r) => r,
            None => return HttpResponse::internal_error("not running"),
        };

        let body: Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(_) => return HttpResponse::bad_request("expected JSON {path}"),
        };

        let rel = match body["path"].as_str() {
            Some(p) => p.to_string(),
            None => return HttpResponse::bad_request("path required"),
        };

        let abs = match resolve(&root, &rel) {
            Ok(p) => p,
            Err(e) => return HttpResponse::bad_request(e),
        };

        match std::fs::create_dir_all(&abs) {
            Ok(()) => {
                // New dir changes parent + ancestors; purge both the new
                // path (stale/empty entry, if any) and its parent chain.
                invalidate_dir_cache(&self.dir_size_cache, &abs);
                if let Some(parent) = abs.parent() {
                    invalidate_dir_cache(&self.dir_size_cache, parent);
                }
                HttpResponse::ok_json(json!({"ok": true, "path": rel}))
            }
            Err(e) => HttpResponse::internal_error(e.to_string()),
        }
    }

    pub fn handle_delete(&self, req: &HttpRequest) -> HttpResponse {
        let guard = self.inner.read();
        let inner = match guard.as_ref() {
            Some(i) => i,
            None => return HttpResponse::internal_error("not running"),
        };

        if !inner.allow_delete {
            return HttpResponse::unauthorized();
        }

        let rel = match query_param(&req.query, "path") {
            Some(p) => p,
            None => return HttpResponse::bad_request("path required"),
        };

        let abs = match resolve(&inner.root, &rel) {
            Ok(p) => p,
            Err(e) => return HttpResponse::bad_request(e),
        };

        let rel = abs.strip_prefix(&inner.root).unwrap_or(&abs).to_path_buf();
        inner.trash_manager.move_to_trash(&abs, &rel, "filebrowser");
        // Removal changes parent + ancestors (purge covers both directions).
        invalidate_dir_cache(&self.dir_size_cache, &abs);
        HttpResponse::ok_json(json!({"ok": true}))
    }

    pub fn handle_download_zip(&self, req: &HttpRequest) -> HttpResponse {
        let root = match self.root() {
            Some(r) => r,
            None => return HttpResponse::internal_error("not running"),
        };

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

        log::info!(
            "handle_download_zip start count={} paths={:?}",
            paths.len(),
            paths
        );
        let start = std::time::Instant::now();
        let resp = match zip_paths(&root, &paths) {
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
            resp.body.len(),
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
        resp
    }

    pub fn handle_batch_delete(&self, req: &HttpRequest, deleted_by: &str) -> HttpResponse {
        let guard = self.inner.read();
        let inner = match guard.as_ref() {
            Some(i) => i,
            None => return HttpResponse::internal_error("not running"),
        };

        if !inner.allow_delete {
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
        let mut deleted = 0usize;
        let mut failed: Vec<Value> = Vec::new();
        for rel in &paths {
            match resolve(&inner.root, rel) {
                Err(e) => failed.push(json!({"path": rel, "error": e})),
                Ok(abs) => {
                    if !abs.exists() {
                        failed.push(json!({"path": rel, "error": "not found"}));
                        continue;
                    }
                    let rel_path = abs.strip_prefix(&inner.root).unwrap_or(&abs).to_path_buf();
                    inner.trash_manager.move_to_trash(&abs, &rel_path, who);
                    if abs.exists() {
                        failed.push(json!({"path": rel, "error": "could not move to trash"}));
                    } else {
                        deleted += 1;
                        invalidate_dir_cache(&self.dir_size_cache, &abs);
                    }
                }
            }
        }

        HttpResponse::ok_json(json!({
            "ok": true,
            "deleted": deleted,
            "requested": paths.len(),
            "failed": failed,
        }))
    }

    pub fn handle_rename(&self, req: &HttpRequest) -> HttpResponse {
        let root = match self.root() {
            Some(r) => r,
            None => return HttpResponse::internal_error("not running"),
        };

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

        let abs_from = match resolve(&root, &from) {
            Ok(p) => p,
            Err(e) => return HttpResponse::bad_request(e),
        };
        let abs_to = match resolve(&root, &to) {
            Ok(p) => p,
            Err(e) => return HttpResponse::bad_request(e),
        };

        match std::fs::rename(&abs_from, &abs_to) {
            Ok(()) => {
                // Both source and destination parent chains changed.
                invalidate_dir_cache(&self.dir_size_cache, &abs_from);
                invalidate_dir_cache(&self.dir_size_cache, &abs_to);
                HttpResponse::ok_json(json!({"ok": true}))
            }
            Err(e) => HttpResponse::internal_error(e.to_string()),
        }
    }

    pub fn handle_create_share(&self, req: &HttpRequest, created_by: &str) -> HttpResponse {
        let root = match self.root() {
            Some(r) => r,
            None => return HttpResponse::internal_error("not running"),
        };

        let body: Value = match serde_json::from_slice(&req.body) {
            Ok(v) => v,
            Err(_) => return HttpResponse::bad_request("expected JSON"),
        };

        let rel = match body["path"].as_str() {
            Some(p) => p.to_string(),
            None => return HttpResponse::bad_request("path required"),
        };

        let abs = match resolve(&root, &rel) {
            Ok(p) => p,
            Err(e) => return HttpResponse::bad_request(e),
        };

        if !abs.exists() {
            return HttpResponse::not_found(format!("{rel} not found"));
        }

        let password = body["password"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        let expires_hours = body["expires_hours"].as_u64();

        let token = Uuid::new_v4().to_string().replace('-', "");
        let name = abs
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| rel.clone());

        let share = Share {
            token: token.clone(),
            path: rel,
            is_dir: abs.is_dir(),
            name,
            password_protected: password.is_some(),
            password_hash: password.as_deref().map(crate::crypto::hash_password),
            expires_ms: expires_hours.map(|h| now_ms() + h * 3600 * 1000),
            created_by: created_by.to_string(),
            created_ms: now_ms(),
            download_count: 0,
        };

        let url = format!("/s/{}", token);
        let resp = json!({"ok": true, "token": token, "url": url, "share": share});

        self.shares.write().insert(token, share);
        HttpResponse::ok_json(resp)
    }

    /// Create one share link per path. Keeps the single-share behaviour
    /// (one token per file or folder) and just runs it in a loop, so every
    /// entry in the response can be opened and revoked on its own.
    pub fn handle_batch_share(&self, req: &HttpRequest, created_by: &str) -> HttpResponse {
        let root = match self.root() {
            Some(r) => r,
            None => return HttpResponse::internal_error("not running"),
        };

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
        if paths.len() > 100 {
            return HttpResponse::bad_request("too many paths selected (max 100)");
        }

        let password = body["password"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        let expires_hours = body["expires_hours"].as_u64();

        let mut shares_out: Vec<Value> = Vec::new();
        let mut failed: Vec<Value> = Vec::new();
        for rel in paths {
            let abs = match resolve(&root, &rel) {
                Ok(p) => p,
                Err(e) => {
                    failed.push(json!({"path": rel, "error": e}));
                    continue;
                }
            };
            if !abs.exists() {
                failed.push(json!({"path": rel, "error": "not found"}));
                continue;
            }
            let token = Uuid::new_v4().to_string().replace('-', "");
            let name = abs
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| rel.clone());
            let share = Share {
                token: token.clone(),
                path: rel.clone(),
                is_dir: abs.is_dir(),
                name,
                password_protected: password.is_some(),
                password_hash: password.as_deref().map(crate::crypto::hash_password),
                expires_ms: expires_hours.map(|h| now_ms() + h * 3600 * 1000),
                created_by: created_by.to_string(),
                created_ms: now_ms(),
                download_count: 0,
            };
            let url = format!("/s/{}", token);
            shares_out.push(json!({"token": token, "url": url, "path": rel}));
            self.shares.write().insert(token, share);
        }

        HttpResponse::ok_json(json!({
            "ok": true,
            "shares": shares_out,
            "failed": failed,
        }))
    }

    pub fn handle_list_shares(&self, _role: &str) -> HttpResponse {
        let guard = self.shares.read();
        let shares: Vec<&Share> = guard.values().filter(|s| !s.is_expired()).collect();
        HttpResponse::ok_json(json!({"shares": shares}))
    }

    pub fn handle_delete_share(&self, req: &HttpRequest, user: &str, role: &str) -> HttpResponse {
        let token = match query_param(&req.query, "token") {
            Some(t) => t,
            None => return HttpResponse::bad_request("token required"),
        };

        let mut guard = self.shares.write();
        match guard.get(&token) {
            None => return HttpResponse::not_found("share not found"),
            Some(s) => {
                if role != "admin" && s.created_by != user {
                    return HttpResponse::unauthorized();
                }
            }
        }
        guard.remove(&token);
        HttpResponse::ok_json(json!({"ok": true}))
    }

    pub fn handle_share_access(&self, req: &HttpRequest, token: &str) -> HttpResponse {
        let root = match self.inner.read().as_ref().map(|i| i.root.clone()) {
            Some(r) => r,
            None => return HttpResponse::internal_error("not running"),
        };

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

        if share.password_protected {
            if req.method == "POST" {
                let body: Value = serde_json::from_slice(&req.body).unwrap_or_default();
                let provided = body["password"].as_str().unwrap_or("");
                if !share.check_password(provided) {
                    return share_password_page(token, true);
                }
            } else {
                return share_password_page(token, false);
            }
        }

        let abs = match resolve(&root, &share.path) {
            Ok(p) => p,
            Err(e) => return share_error_page(&e),
        };

        if !abs.exists() {
            return share_error_page("The shared file no longer exists.");
        }

        if let Some(s) = self.shares.write().get_mut(token) {
            s.download_count += 1;
        }

        if abs.is_dir() {
            log::info!(
                "handle_share_access zip dir start token={} path={}",
                token,
                share.path
            );
            let start = std::time::Instant::now();
            let resp = zip_directory(&abs, &share.path);
            log::info!(
                "handle_share_access zip dir done token={} status={} bytes_out={} elapsed_ms={}",
                token,
                resp.status,
                resp.body.len(),
                start.elapsed().as_millis()
            );
            if resp.status >= 500 {
                log::error!(
                    "handle_share_access zip dir failed token={} status={} body={}",
                    token,
                    resp.status,
                    String::from_utf8_lossy(&resp.body)
                );
            }
            resp
        } else {
            match std::fs::read(&abs) {
                Err(e) => HttpResponse::internal_error(e.to_string()),
                Ok(bytes) => {
                    let ct = mime_for_file(&share.path);
                    let name = abs
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| share.name.clone());
                    HttpResponse {
                        status: 200,
                        content_type: ct.to_string(),
                        headers: {
                            let mut h = HashMap::with_capacity(1);
                            h.insert(
                                "content-disposition".into(),
                                format!("attachment; filename=\"{}\"", name),
                            );
                            h
                        },
                        body: bytes,
                    }
                }
            }
        }
    }

    pub fn handle_preview(&self, req: &HttpRequest) -> HttpResponse {
        let root = match self.root() {
            Some(r) => r,
            None => return HttpResponse::internal_error("not running"),
        };

        let rel = match query_param(&req.query, "path") {
            Some(p) => p,
            None => return HttpResponse::bad_request("path required"),
        };

        let abs = match resolve(&root, &rel) {
            Ok(p) => p,
            Err(e) => return HttpResponse::bad_request(e),
        };

        if abs.is_dir() {
            return HttpResponse::bad_request("cannot preview a directory");
        }

        match std::fs::read(&abs) {
            Err(e) => HttpResponse::internal_error(e.to_string()),
            Ok(bytes) => {
                let ct = mime_for_file(&rel);
                let name = abs
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "file".to_string());
                HttpResponse {
                    status: 200,
                    content_type: ct.to_string(),
                    headers: {
                        let mut h = HashMap::with_capacity(2);
                        h.insert(
                            "content-disposition".into(),
                            format!("inline; filename=\"{}\"", name),
                        );
                        h.insert("cache-control".into(), "private, max-age=60".into());
                        h
                    },
                    body: bytes,
                }
            }
        }
    }

    pub fn handle_read(&self, req: &HttpRequest) -> HttpResponse {
        let root = match self.root() {
            Some(r) => r,
            None => return HttpResponse::internal_error("not running"),
        };

        let rel = match query_param(&req.query, "path") {
            Some(p) => p,
            None => return HttpResponse::bad_request("path required"),
        };

        let force = query_param(&req.query, "force")
            .map(|v| v == "1" || v == "true")
            .unwrap_or(false);

        let abs = match resolve(&root, &rel) {
            Ok(p) => p,
            Err(e) => return HttpResponse::bad_request(e),
        };

        if abs.is_dir() {
            return HttpResponse::bad_request("cannot read a directory");
        }

        let meta = match std::fs::metadata(&abs) {
            Ok(m) => m,
            Err(e) => return HttpResponse::internal_error(e.to_string()),
        };

        const MAX_READ_BYTES: u64 = 2 * 1024 * 1024;
        if meta.len() > MAX_READ_BYTES {
            return HttpResponse::bad_request(format!(
                "file too large to edit ({} MB > 2 MB limit)",
                meta.len() / (1024 * 1024)
            ));
        }

        if !force && !is_text_file(&rel) && !sniff_is_text(&abs) {
            return HttpResponse::bad_request(
                "file does not appear to be text. Use force=1 to open anyway.",
            );
        }

        match std::fs::read(&abs) {
            Err(e) => HttpResponse::internal_error(e.to_string()),
            Ok(bytes) => {
                let content = String::from_utf8(bytes)
                    .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
                let lang = monaco_language(&rel);
                HttpResponse::ok_json(json!({
                    "content":  content,
                    "size":     meta.len(),
                    "language": lang,
                    "path":     rel,
                    "forced":   force,
                }))
            }
        }
    }

    pub fn handle_write(&self, req: &HttpRequest) -> HttpResponse {
        let guard = self.inner.read();
        let inner = match guard.as_ref() {
            Some(i) => i,
            None => return HttpResponse::internal_error("not running"),
        };

        if req.body.len() as u64 > inner.max_upload_bytes {
            return HttpResponse::bad_request(format!(
                "content exceeds limit of {} MB",
                inner.max_upload_bytes / (1024 * 1024)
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

        let force = body["force"].as_bool().unwrap_or(false);

        let abs = match resolve(&inner.root, &rel) {
            Ok(p) => p,
            Err(e) => return HttpResponse::bad_request(e),
        };

        if !force && !is_text_file(&rel) {
            let ok_by_content = abs.exists() && sniff_is_text(&abs);
            if !ok_by_content {
                return HttpResponse::bad_request(
                    "file type not writable via editor. Pass \"force\": true to override.",
                );
            }
        }

        match std::fs::write(&abs, content.as_bytes()) {
            Ok(()) => {
                invalidate_dir_cache(&self.dir_size_cache, &abs);
                HttpResponse::ok_json(json!({
                    "ok":   true,
                    "path": rel,
                    "size": content.len(),
                }))
            }
            Err(e) => HttpResponse::internal_error(e.to_string()),
        }
    }

    pub fn handle_copy(&self, req: &HttpRequest) -> HttpResponse {
        let root = match self.root() {
            Some(r) => r,
            None => return HttpResponse::internal_error("not running"),
        };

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

        let abs_from = match resolve(&root, &from) {
            Ok(p) => p,
            Err(e) => return HttpResponse::bad_request(e),
        };
        let abs_to = match resolve(&root, &to) {
            Ok(p) => p,
            Err(e) => return HttpResponse::bad_request(e),
        };

        if !abs_from.exists() {
            return HttpResponse::not_found(format!("{from} not found"));
        }
        if abs_to.exists() {
            return HttpResponse::bad_request(format!("destination {to} already exists"));
        }

        let result = if abs_from.is_dir() {
            copy_dir_all(&abs_from, &abs_to)
        } else {
            std::fs::copy(&abs_from, &abs_to)
                .map(|_| ())
                .map_err(|e| e.to_string())
        };

        match result {
            Ok(()) => {
                invalidate_dir_cache(&self.dir_size_cache, &abs_to);
                HttpResponse::ok_json(json!({"ok": true, "from": from, "to": to}))
            }
            Err(e) => HttpResponse::internal_error(e),
        }
    }

    pub fn handle_batch_copy(&self, req: &HttpRequest) -> HttpResponse {
        let root = match self.root() {
            Some(r) => r,
            None => return HttpResponse::internal_error("not running"),
        };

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
            let abs_dest_dir = match resolve(&root, dest_dir) {
                Ok(p) => p,
                Err(e) => return HttpResponse::bad_request(e),
            };
            if abs_dest_dir.exists() && !abs_dest_dir.is_dir() {
                return HttpResponse::bad_request("destination is not a folder");
            }
            if !abs_dest_dir.exists() {
                if let Err(e) = std::fs::create_dir_all(&abs_dest_dir) {
                    return HttpResponse::internal_error(e.to_string());
                }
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
        let mut failed: Vec<Value> = Vec::new();
        for (from, to) in jobs {
            let abs_from = match resolve(&root, &from) {
                Ok(p) => p,
                Err(e) => {
                    failed.push(json!({"path": from, "error": e}));
                    continue;
                }
            };
            let abs_to = match resolve(&root, &to) {
                Ok(p) => p,
                Err(e) => {
                    failed.push(json!({"path": from, "error": e}));
                    continue;
                }
            };
            if !abs_from.exists() {
                failed.push(json!({"path": from, "error": "not found"}));
                continue;
            }
            if abs_to.exists() {
                failed.push(json!({"path": from, "to": to, "error": "destination already exists"}));
                continue;
            }
            if let Some(parent) = abs_to.parent() {
                if !parent.exists() {
                    if let Err(e) = std::fs::create_dir_all(parent) {
                        failed.push(json!({"path": from, "error": e.to_string()}));
                        continue;
                    }
                }
            }
            let result = if abs_from.is_dir() {
                copy_dir_all(&abs_from, &abs_to)
            } else {
                std::fs::copy(&abs_from, &abs_to)
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            };
            match result {
                Ok(()) => {
                    invalidate_dir_cache(&self.dir_size_cache, &abs_to);
                    copied.push(json!({"from": from, "to": to}))
                }
                Err(e) => failed.push(json!({"path": from, "error": e})),
            }
        }

        HttpResponse::ok_json(json!({
            "ok": true,
            "copied": copied,
            "failed": failed,
        }))
    }

    pub fn handle_search(&self, req: &HttpRequest) -> HttpResponse {
        let root = match self.root() {
            Some(r) => r,
            None => return HttpResponse::internal_error("not running"),
        };

        let rel = query_param(&req.query, "path").unwrap_or_default();
        let query = match query_param(&req.query, "q") {
            Some(q) if !q.is_empty() => q.to_lowercase(),
            _ => return HttpResponse::bad_request("q required"),
        };
        let max_results: usize = query_param(&req.query, "max_results")
            .and_then(|s| s.parse().ok())
            .unwrap_or(200)
            .min(500);

        let base = match resolve(&root, &rel) {
            Ok(p) => p,
            Err(e) => return HttpResponse::bad_request(e),
        };

        if !base.is_dir() {
            return HttpResponse::bad_request("path must be a directory");
        }

        let mut results: Vec<Value> = Vec::with_capacity(max_results);
        search_dir(&base, &base, &query, max_results, &mut results);

        HttpResponse::ok_json(json!({
            "path":      rel,
            "query":     query,
            "results":   results,
            "truncated": results.len() >= max_results,
        }))
    }

    pub fn handle_thumb(&self, req: &HttpRequest) -> HttpResponse {
        self.handle_preview(req)
    }

    pub fn handle_detect(&self, req: &HttpRequest) -> HttpResponse {
        let root = match self.root() {
            Some(r) => r,
            None => return HttpResponse::internal_error("not running"),
        };

        let rel = match query_param(&req.query, "path") {
            Some(p) => p,
            None => return HttpResponse::bad_request("path required"),
        };

        let abs = match resolve(&root, &rel) {
            Ok(p) => p,
            Err(e) => return HttpResponse::bad_request(e),
        };

        if !abs.exists() {
            return HttpResponse::not_found(format!("{rel} not found"));
        }

        let is_dir = abs.is_dir();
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
            let s = abs.metadata().map(|m| m.len()).unwrap_or(0);
            (s, s, 1, false)
        };
        let by_extension = is_text_file(&rel);
        let by_content = if is_dir { false } else { sniff_is_text(&abs) };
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

    pub fn handle_trash_list(&self) -> HttpResponse {
        let guard = self.inner.read();
        let inner = match guard.as_ref() {
            Some(i) => i,
            None => return HttpResponse::internal_error("not running"),
        };
        let entries: Vec<_> = inner
            .trash_manager
            .list_trash()
            .into_iter()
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
        let guard = self.inner.read();
        let inner = match guard.as_ref() {
            Some(i) => i,
            None => return HttpResponse::internal_error("not running"),
        };
        let original: Option<std::path::PathBuf> = inner
            .trash_manager
            .list_trash()
            .iter()
            .find(|e| e.id == id)
            .map(|e| e.original_path.clone());
        let dest: Option<std::path::PathBuf> = req.json().ok().and_then(|v: Value| {
            v.get("dest")
                .and_then(|d| d.as_str())
                .filter(|s| !s.is_empty())
                .map(std::path::PathBuf::from)
        });
        match inner
            .trash_manager
            .restore_entry_with_dest(id, dest.as_deref())
        {
            Ok(restored) => {
                if let Some(prefix) = original {
                    bytehive_core::clear_ledger_covering(&inner.root, &[prefix]);
                }
                // Restored file/dir changes its parent + ancestors.
                invalidate_dir_cache(&self.dir_size_cache, &inner.root.join(&restored));
                HttpResponse::ok_json(json!({ "ok": true, "path": restored }))
            }
            Err(bytehive_core::TrashRestoreError::DestinationExists(p)) => {
                HttpResponse::conflict(format!("destination already exists: {p:?}"))
            }
            Err(e) => HttpResponse::bad_request(e.to_string()),
        }
    }

    pub fn handle_trash_purge_entry(&self, id: &str) -> HttpResponse {
        let guard = self.inner.read();
        let inner = match guard.as_ref() {
            Some(i) => i,
            None => return HttpResponse::internal_error("not running"),
        };
        let prefix: Option<std::path::PathBuf> = inner
            .trash_manager
            .list_trash()
            .iter()
            .find(|e| e.id == id)
            .map(|e| e.original_path.clone());
        match inner.trash_manager.purge_entry(id) {
            Ok(()) => {
                if let Some(p) = prefix {
                    bytehive_core::clear_ledger_covering(&inner.root, &[p]);
                }
                HttpResponse::ok_json(json!({ "ok": true }))
            }
            Err(e) => HttpResponse::not_found(e),
        }
    }

    pub fn handle_trash_empty(&self) -> HttpResponse {
        let guard = self.inner.read();
        let inner = match guard.as_ref() {
            Some(i) => i,
            None => return HttpResponse::internal_error("not running"),
        };
        let prefixes: Vec<std::path::PathBuf> = inner
            .trash_manager
            .list_trash()
            .into_iter()
            .map(|e| e.original_path)
            .collect();
        let count = inner.trash_manager.empty();
        if !prefixes.is_empty() {
            bytehive_core::clear_ledger_covering(&inner.root, &prefixes);
        }
        HttpResponse::ok_json(json!({ "ok": true, "purged": count }))
    }

    pub fn handle_trash_purge_expired(&self) -> HttpResponse {
        let guard = self.inner.read();
        let inner = match guard.as_ref() {
            Some(i) => i,
            None => return HttpResponse::internal_error("not running"),
        };
        let before = inner.trash_manager.list_trash();
        let count = inner.trash_manager.purge_expired();
        if count > 0 {
            let after_ids: std::collections::HashSet<String> = inner
                .trash_manager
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
                bytehive_core::clear_ledger_covering(&inner.root, &purged);
            }
        }
        HttpResponse::ok_json(json!({ "ok": true, "purged": count }))
    }
}
