//! Local JSON-backed notes storage.
//!
//! Used when `[apps.notes].share_id` is unset or empty. All notes live in a
//! single deterministic JSON file (`notes.json`) next to the server's other
//! files (same directory as `config.toml` / `users/`). Mutations are
//! serialised by a shared lock and written atomically via a same-directory
//! temp file + fsync + rename.

use crate::app::{NotesApp, NotesState};
use crate::fs_util::{
    hash_content, note_rel_from_name, now_ms, parse_dir_rel, parse_note_rel,
};
use crate::handlers::{
    conflict_note, json_status, payload_too_large, query_param, MAX_SEARCH_RESULTS,
};
use bytehive_core::safefs::RelPath;
use bytehive_core::users::AuthContext;
use bytehive_core::{HttpRequest, HttpResponse};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// File name of the local JSON notes store (placed in the config directory).
pub const LOCAL_NOTES_FILE: &str = "notes.json";
/// Synthetic `share_id` used in bus payloads for local-mode events.
pub const LOCAL_SHARE_ID: &str = "local";

fn default_version() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalNote {
    pub content: String,
    pub modified_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalFolder {
    pub modified_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalStore {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub notes: BTreeMap<String, LocalNote>,
    #[serde(default)]
    pub folders: BTreeMap<String, LocalFolder>,
}

impl Default for LocalStore {
    fn default() -> Self {
        Self {
            version: 1,
            notes: BTreeMap::new(),
            folders: BTreeMap::new(),
        }
    }
}

impl LocalStore {
    fn validate(&self, path: &Path) -> Result<(), String> {
        if self.version != 1 {
            return Err(format!(
                "unsupported notes store version {} in {}",
                self.version,
                path.display()
            ));
        }
        for key in self.notes.keys() {
            if let Err(e) = parse_note_rel(key) {
                return Err(format!(
                    "invalid note key {key:?} in {}: {e}",
                    path.display()
                ));
            }
        }
        for key in self.folders.keys() {
            let normalized = match parse_dir_rel(key) {
                Ok(Some(rp)) => rp.to_string_lossy(),
                Ok(None) => {
                    return Err(format!(
                        "invalid folder key {key:?} in {}: empty",
                        path.display()
                    ))
                }
                Err(e) => {
                    return Err(format!(
                        "invalid folder key {key:?} in {}: {e}",
                        path.display()
                    ))
                }
            };
            if normalized != *key {
                return Err(format!(
                    "invalid folder key {key:?} in {}: non-canonical",
                    path.display()
                ));
            }
        }
        Ok(())
    }
}

/// Load and validate the local store. A missing file yields an empty store;
/// unreadable/corrupt files return a clear error (mapped to HTTP 500).
fn load_store(path: &Path) -> Result<LocalStore, String> {
    match fs::read_to_string(path) {
        Ok(raw) => {
            let store: LocalStore = serde_json::from_str(&raw)
                .map_err(|e| format!("cannot parse notes store {}: {e}", path.display()))?;
            store.validate(path)?;
            Ok(store)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(LocalStore::default()),
        Err(e) => Err(format!("cannot read notes store {}: {e}", path.display())),
    }
}

/// Atomically save the local store: write a same-directory temp file, fsync,
/// then rename over the destination.
fn save_store(path: &Path, store: &LocalStore) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf);
    if let Some(parent) = &parent {
        fs::create_dir_all(parent).map_err(|e| {
            format!(
                "cannot create notes store directory {}: {e}",
                parent.display()
            )
        })?;
    }
    let mut data = serde_json::to_vec_pretty(store)
        .map_err(|e| format!("cannot serialize notes store: {e}"))?;
    data.push(b'\n');

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let filename = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(LOCAL_NOTES_FILE);
    let tmp_name = format!(
        ".{filename}.tmp-{}-{}-{seq}",
        std::process::id(),
        now_ms()
    );
    let tmp_path = match &parent {
        Some(parent) => parent.join(&tmp_name),
        None => PathBuf::from(&tmp_name),
    };

    let result = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(&data)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, path)?;
        if let Some(parent) = &parent {
            if let Ok(dir) = File::open(parent) {
                let _ = dir.sync_all();
            }
        }
        Ok(())
    })();
    if let Err(e) = result {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "cannot write notes store {}: {e}",
            path.display()
        ));
    }
    Ok(())
}

fn internal_error(msg: impl Into<String>) -> HttpResponse {
    HttpResponse::internal_error(msg)
}

/// Create all folder prefixes (including `dir` itself) that are missing.
fn ensure_folder_path(store: &mut LocalStore, dir: &RelPath, modified_ms: u64) {
    let full = dir.to_string_lossy();
    let mut current = String::new();
    for part in full.split('/') {
        if !current.is_empty() {
            current.push('/');
        }
        current.push_str(part);
        store
            .folders
            .entry(current.clone())
            .or_insert_with(|| LocalFolder { modified_ms });
    }
}

/// Return `Ok(())` if no ancestor folder prefix of `rel` is stored as a note.
fn check_ancestors_not_notes(store: &LocalStore, rel: &RelPath) -> Result<(), HttpResponse> {
    let full = rel.to_string_lossy();
    let parts: Vec<&str> = full.split('/').collect();
    if parts.len() <= 1 {
        return Ok(());
    }
    let mut current = String::new();
    for part in &parts[..parts.len() - 1] {
        if !current.is_empty() {
            current.push('/');
        }
        current.push_str(part);
        if store.notes.contains_key(&current) {
            return Err(HttpResponse::not_found("parent is not a directory"));
        }
    }
    Ok(())
}

/// Detect whether a raw client path refers to an existing folder in the store.
fn raw_is_folder(store: &LocalStore, raw: &str) -> bool {
    match parse_dir_rel(raw) {
        Ok(Some(rp)) => store.folders.contains_key(&rp.to_string_lossy()),
        _ => false,
    }
}

fn note_fields(path: &str, note: &LocalNote) -> Value {
    let name = path.rsplit('/').next().unwrap_or(path);
    let title = name.strip_suffix(".md").unwrap_or(name);
    let size = note.content.as_bytes().len() as u64;
    json!({
        "name": name,
        "title": title,
        "path": path,
        "is_dir": false,
        "size": size,
        "mtime": note.modified_ms / 1000,
        "modified_ms": note.modified_ms,
    })
}

fn folder_fields(path: &str, folder: &LocalFolder) -> Value {
    let name = path.rsplit('/').next().unwrap_or(path);
    json!({
        "name": name,
        "title": name,
        "path": path,
        "is_dir": true,
        "size": 0,
        "mtime": folder.modified_ms / 1000,
        "modified_ms": folder.modified_ms,
    })
}

fn sort_entries(entries: &mut [Value]) {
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
}

// ─── HTTP handlers ───────────────────────────────────────────────────────────

pub(crate) fn handle_list(
    app: &NotesApp,
    state: &NotesState,
    req: &HttpRequest,
    _auth: &AuthContext,
) -> HttpResponse {
    let prefix_raw = query_param(&req.query, "prefix").unwrap_or_default();
    let prefix = match parse_dir_rel(&prefix_raw) {
        Ok(p) => p,
        Err(e) => return HttpResponse::bad_request(e.to_string()),
    };
    let _guard = app.json_lock.lock();
    let store = match load_store(&state.local_notes_path) {
        Ok(s) => s,
        Err(e) => return internal_error(e),
    };

    let prefix_is_dir = prefix
        .as_ref()
        .map(|p| store.folders.contains_key(&p.to_string_lossy()))
        .unwrap_or(true);

    let mut entries: Vec<Value> = Vec::new();
    for (key, folder) in &store.folders {
        let rel = match RelPath::parse(key) {
            Ok(r) => r,
            Err(e) => return internal_error(format!("invalid folder key {key:?}: {e}")),
        };
        if let Some(p) = &prefix {
            if prefix_is_dir {
                if !(rel.starts_with(p) && rel != *p) {
                    continue;
                }
            } else if !rel.starts_with(p) {
                continue;
            }
        }
        entries.push(folder_fields(key, folder));
    }
    for (key, note) in &store.notes {
        let rel = match RelPath::parse(key) {
            Ok(r) => r,
            Err(e) => return internal_error(format!("invalid note key {key:?}: {e}")),
        };
        if let Some(p) = &prefix {
            if prefix_is_dir {
                if !(rel.starts_with(p) && rel != *p) {
                    continue;
                }
            } else if !rel.starts_with(p) {
                continue;
            }
        }
        entries.push(note_fields(key, note));
    }
    sort_entries(&mut entries);

    let notes = entries.clone();
    HttpResponse::ok_json(json!({
        "prefix": prefix_raw,
        "entries": entries,
        "notes": notes,
    }))
}

pub(crate) fn handle_read(
    app: &NotesApp,
    state: &NotesState,
    req: &HttpRequest,
    _auth: &AuthContext,
) -> HttpResponse {
    let raw_path = match query_param(&req.query, "path") {
        Some(p) => p,
        None => return HttpResponse::bad_request("path required"),
    };
    let parsed = parse_note_rel(&raw_path);
    let _guard = app.json_lock.lock();
    let store = match load_store(&state.local_notes_path) {
        Ok(s) => s,
        Err(e) => return internal_error(e),
    };
    let rel = match parsed {
        Ok(r) => r,
        Err(e) => {
            if raw_is_folder(&store, &raw_path) {
                return HttpResponse::bad_request("not a file");
            }
            return HttpResponse::bad_request(e.to_string());
        }
    };
    let key = rel.to_string_lossy();
    if store.folders.contains_key(&key) {
        return HttpResponse::bad_request("not a file");
    }
    let Some(note) = store.notes.get(&key) else {
        return HttpResponse::not_found("note not found");
    };
    let bytes = note.content.as_bytes();
    let hash = hash_content(bytes);
    HttpResponse::ok_json(json!({
        "path": key,
        "content": note.content,
        "hash": hash,
        "size": bytes.len() as u64,
        "modified_ms": note.modified_ms,
        "editable": true,
        "role": "editor",
    }))
}

pub(crate) fn handle_write(
    app: &NotesApp,
    state: &NotesState,
    req: &HttpRequest,
    auth: &AuthContext,
) -> HttpResponse {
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
    let parsed = parse_note_rel(&body.path);
    let size = body.content.len() as u64;
    if parsed.is_ok() && size > state.max_note_bytes {
        return payload_too_large(format!(
            "note exceeds maximum size of {} bytes",
            state.max_note_bytes
        ));
    }

    let action_ms = body.action_ms.unwrap_or_else(now_ms);
    let base_hash = body
        .base_hash
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase());

    let _guard = app.json_lock.lock();
    let mut store = match load_store(&state.local_notes_path) {
        Ok(s) => s,
        Err(e) => return internal_error(e),
    };
    let rel = match parsed {
        Ok(r) => r,
        Err(e) => {
            if raw_is_folder(&store, &body.path) {
                return HttpResponse::bad_request("is a directory");
            }
            return HttpResponse::bad_request(e.to_string());
        }
    };
    let key = rel.to_string_lossy();
    if store.folders.contains_key(&key) {
        return HttpResponse::bad_request("is a directory");
    }
    if let Err(resp) = check_ancestors_not_notes(&store, &rel) {
        return resp;
    }

    if let Some(existing) = store.notes.get(&key).cloned() {
        let current_hash = hash_content(existing.content.as_bytes());
        let matches_base = base_hash.as_deref() == Some(current_hash.as_str());
        if !matches_base {
            return conflict_note(existing.content, current_hash);
        }
        let modified_ms = now_ms();
        let hash = hash_content(body.content.as_bytes());
        store.notes.insert(
            key.clone(),
            LocalNote {
                content: body.content,
                modified_ms,
            },
        );
        if let Err(e) = save_store(&state.local_notes_path, &store) {
            return internal_error(e);
        }
        let payload = json!({
            "share_id": LOCAL_SHARE_ID,
            "path": key,
            "hash": hash,
            "size": size,
            "action_ms": action_ms,
            "user": auth.username,
        });
        NotesApp::publish_bus(state, "notes.updated", payload);
        HttpResponse::ok_json(json!({
            "ok": true,
            "path": key,
            "hash": hash,
            "size": size,
            "action_ms": action_ms,
            "created": false,
        }))
    } else {
        if base_hash.is_some() {
            return conflict_note(String::new(), String::new());
        }
        let modified_ms = now_ms();
        if let Some(parent) = rel.parent() {
            ensure_folder_path(&mut store, &parent, modified_ms);
        }
        let hash = hash_content(body.content.as_bytes());
        store.notes.insert(
            key.clone(),
            LocalNote {
                content: body.content,
                modified_ms,
            },
        );
        if let Err(e) = save_store(&state.local_notes_path, &store) {
            return internal_error(e);
        }
        let payload = json!({
            "share_id": LOCAL_SHARE_ID,
            "path": key,
            "hash": hash,
            "size": size,
            "action_ms": action_ms,
            "user": auth.username,
        });
        NotesApp::publish_bus(state, "notes.created", payload);
        HttpResponse::ok_json(json!({
            "ok": true,
            "path": key,
            "hash": hash,
            "size": size,
            "action_ms": action_ms,
            "created": true,
        }))
    }
}

pub(crate) fn handle_delete(
    app: &NotesApp,
    state: &NotesState,
    req: &HttpRequest,
    auth: &AuthContext,
) -> HttpResponse {
    let raw_path = match query_param(&req.query, "path") {
        Some(p) => p,
        None => return HttpResponse::bad_request("path required"),
    };
    let parsed = parse_note_rel(&raw_path);
    let _guard = app.json_lock.lock();
    let mut store = match load_store(&state.local_notes_path) {
        Ok(s) => s,
        Err(e) => return internal_error(e),
    };
    let rel = match parsed {
        Ok(r) => r,
        Err(e) => {
            if raw_is_folder(&store, &raw_path) {
                return HttpResponse::bad_request("is a directory");
            }
            return HttpResponse::bad_request(e.to_string());
        }
    };
    let key = rel.to_string_lossy();
    if store.folders.contains_key(&key) {
        return HttpResponse::bad_request("is a directory");
    }
    // Local JSON notes live in `<config_dir>/notes.json` with no share root or
    // trash, so deletion here remains permanent.
    if store.notes.remove(&key).is_none() {
        return HttpResponse::not_found("note not found");
    }
    if let Err(e) = save_store(&state.local_notes_path, &store) {
        return internal_error(e);
    }
    NotesApp::publish_bus(
        state,
        "notes.deleted",
        json!({
            "share_id": LOCAL_SHARE_ID,
            "path": key,
            "user": auth.username,
        }),
    );
    HttpResponse::ok_json(json!({ "ok": true, "path": key }))
}

pub(crate) fn handle_mkdir(
    app: &NotesApp,
    state: &NotesState,
    req: &HttpRequest,
    _auth: &AuthContext,
) -> HttpResponse {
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
    let _guard = app.json_lock.lock();
    let mut store = match load_store(&state.local_notes_path) {
        Ok(s) => s,
        Err(e) => return internal_error(e),
    };
    let key = dir_rel.to_string_lossy();
    if store.notes.contains_key(&key) {
        return HttpResponse::bad_request("path is a note");
    }
    if let Err(resp) = check_ancestors_not_notes(&store, &dir_rel) {
        return resp;
    }
    let modified_ms = now_ms();
    ensure_folder_path(&mut store, &dir_rel, modified_ms);
    if let Err(e) = save_store(&state.local_notes_path, &store) {
        return internal_error(e);
    }
    HttpResponse::ok_json(json!({ "ok": true, "path": key }))
}

pub(crate) fn handle_rename(
    app: &NotesApp,
    state: &NotesState,
    req: &HttpRequest,
    auth: &AuthContext,
) -> HttpResponse {
    #[derive(Deserialize)]
    struct RenameBody {
        path: String,
        name: String,
        #[serde(default)]
        action_ms: Option<u64>,
    }
    let body: RenameBody = match serde_json::from_slice(&req.body) {
        Ok(b) => b,
        Err(_) => return HttpResponse::bad_request("expected JSON {path, name, action_ms?}"),
    };
    let old_rel = match parse_note_rel(&body.path) {
        Ok(r) => r,
        Err(e) => {
            // A folder source may not look like a note path; report it as a
            // directory when it names an existing folder in the store.
            if parse_dir_rel(&body.path).ok().flatten().is_some() {
                let _guard = app.json_lock.lock();
                let store = match load_store(&state.local_notes_path) {
                    Ok(s) => s,
                    Err(err) => return internal_error(err),
                };
                if raw_is_folder(&store, &body.path) {
                    return HttpResponse::bad_request("is a directory");
                }
            }
            return HttpResponse::bad_request(e.to_string());
        }
    };
    let new_rel = match note_rel_from_name(old_rel.parent().as_ref(), &body.name) {
        Ok(r) => r,
        Err(e) => return HttpResponse::bad_request(e.to_string()),
    };
    let action_ms = body.action_ms.unwrap_or_else(now_ms);
    let old_key = old_rel.to_string_lossy();
    let new_key = new_rel.to_string_lossy();
    let new_name = new_rel.file_name().to_string_lossy().into_owned();
    let new_title = new_name
        .strip_suffix(".md")
        .unwrap_or(&new_name)
        .to_string();

    if old_rel == new_rel {
        return HttpResponse::ok_json(json!({
            "ok": true,
            "old_path": old_key,
            "path": new_key,
            "name": new_name,
            "title": new_title,
            "action_ms": action_ms,
        }));
    }

    let _guard = app.json_lock.lock();
    let mut store = match load_store(&state.local_notes_path) {
        Ok(s) => s,
        Err(e) => return internal_error(e),
    };
    if store.folders.contains_key(&old_key) {
        return HttpResponse::bad_request("is a directory");
    }
    let Some(note) = store.notes.get(&old_key).cloned() else {
        return HttpResponse::not_found("note not found");
    };
    if store.notes.contains_key(&new_key) || store.folders.contains_key(&new_key) {
        return json_status(409, json!({ "error": "name taken" }));
    }
    store.notes.remove(&old_key);
    store.notes.insert(new_key.clone(), note);
    if let Err(e) = save_store(&state.local_notes_path, &store) {
        return internal_error(e);
    }
    NotesApp::publish_bus(
        state,
        "notes.renamed",
        json!({
            "share_id": LOCAL_SHARE_ID,
            "path": new_key,
            "old_path": old_key,
            "action_ms": action_ms,
            "user": auth.username,
        }),
    );
    HttpResponse::ok_json(json!({
        "ok": true,
        "old_path": old_key,
        "path": new_key,
        "name": new_name,
        "title": new_title,
        "action_ms": action_ms,
    }))
}

pub(crate) fn handle_search(
    app: &NotesApp,
    state: &NotesState,
    req: &HttpRequest,
    _auth: &AuthContext,
) -> HttpResponse {
    let query = match query_param(&req.query, "q") {
        Some(q) if !q.trim().is_empty() => q,
        _ => return HttpResponse::bad_request("q required"),
    };
    let _guard = app.json_lock.lock();
    let store = match load_store(&state.local_notes_path) {
        Ok(s) => s,
        Err(e) => return internal_error(e),
    };
    let needle = query.to_lowercase();
    let mut results: Vec<Value> = Vec::new();
    let mut truncated = false;
    for (path, note) in &store.notes {
        let path_lower = path.to_lowercase();
        let name_match = path_lower.contains(&needle);
        let matched = name_match || note.content.to_lowercase().contains(&needle);
        if !matched {
            continue;
        }
        if results.len() >= MAX_SEARCH_RESULTS {
            truncated = true;
            break;
        }
        let mut value = note_fields(path, note);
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
