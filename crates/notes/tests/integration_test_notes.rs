#![cfg(test)]

use bytehive_core::app::{App, AppContext};
use bytehive_core::config::{FrameworkConfig, GrantDef, ShareDef};
use bytehive_core::html::NOTES_HTML;
use bytehive_core::shares::ShareStore;
use bytehive_core::users::{AuthContext, AuthMethod, UserStore};
use bytehive_core::{AppRegistry, AppStatus, HttpRequest, HttpResponse, MessageBus, TrashManager};
use bytehive_notes::{hash_content, NotesApp, NotesConfig};
use crossbeam_channel::{bounded, Sender};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier};
use tempfile::TempDir;

struct Running {
    app: Arc<NotesApp>,
    bus: Arc<MessageBus>,
    _shutdown: Sender<()>,
}

fn start_cfg(cfg: FrameworkConfig) -> Running {
    start_cfg_at(cfg, PathBuf::from("config.toml"))
}

fn start_cfg_at(cfg: FrameworkConfig, config_path: PathBuf) -> Running {
    let app = NotesApp::new();
    let bus = MessageBus::new();
    let shares = ShareStore::from_config(&cfg, Some(config_path.clone()));
    let (tx, rx) = bounded(1);
    let ctx = AppContext {
        bus: Arc::clone(&bus),
        config: cfg.app_config("notes"),
        shutdown: rx,
        auth_service: UserStore::empty(),
        config_path,
        shares,
    };
    app.start(ctx).expect("notes start");
    Running {
        app,
        bus,
        _shutdown: tx,
    }
}

fn notes_apps(
    folder: Option<&str>,
    share_id: Option<&str>,
    max_note_bytes: Option<u64>,
) -> HashMap<String, toml::Value> {
    let mut table = toml::map::Map::new();
    if let Some(s) = share_id {
        table.insert("share_id".into(), toml::Value::String(s.into()));
    }
    if let Some(f) = folder {
        table.insert("folder".into(), toml::Value::String(f.into()));
    }
    if let Some(m) = max_note_bytes {
        table.insert("max_note_bytes".into(), toml::Value::Integer(m as i64));
    }
    let mut apps = HashMap::new();
    apps.insert("notes".into(), toml::Value::Table(table));
    apps
}

fn share_def(id: &str, name: &str, path: &Path, owner: &str) -> ShareDef {
    ShareDef {
        id: id.into(),
        name: name.into(),
        path: path.to_string_lossy().into_owned(),
        owner: owner.into(),
    }
}

fn grant(share_id: &str, pt: &str, principal: &str, role: &str, prefix: &str) -> GrantDef {
    GrantDef {
        share_id: share_id.into(),
        principal_type: pt.into(),
        principal: principal.into(),
        role: role.into(),
        prefix: prefix.into(),
    }
}

fn user_ctx(username: &str, groups: &[&str]) -> AuthContext {
    AuthContext {
        username: username.into(),
        display_name: username.into(),
        groups: groups.iter().map(|g| g.to_string()).collect(),
        method: AuthMethod::Session,
    }
}

fn owner() -> AuthContext {
    user_ctx("owner", &["user"])
}
fn admin() -> AuthContext {
    user_ctx("admin", &["admin", "user"])
}
fn eve() -> AuthContext {
    user_ctx("eve", &["user"])
}
fn bob() -> AuthContext {
    user_ctx("bob", &["user"])
}
fn carol() -> AuthContext {
    user_ctx("carol", &["user"])
}
fn nobody() -> AuthContext {
    user_ctx("nobody", &["user"])
}

fn default_grants() -> Vec<GrantDef> {
    vec![
        grant("s1", "user", "eve", "editor", ""),
        grant("s1", "user", "bob", "viewer", ""),
        grant("s1", "user", "carol", "viewer", "Notes/sub"),
    ]
}

struct Fx {
    _tmp: TempDir,
    root: PathBuf,
    config_dir: PathBuf,
    running: Running,
}

impl Fx {
    fn new(grants: Vec<GrantDef>, folder: Option<&str>, share_id: Option<&str>, max: Option<u64>) -> Self {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("share");
        std::fs::create_dir_all(&root).unwrap();
        let config_dir = tmp.path().join("cfg");
        std::fs::create_dir_all(&config_dir).unwrap();
        let cfg = FrameworkConfig {
            shares: vec![share_def("s1", "Docs", &root, "owner")],
            grants,
            apps: notes_apps(folder, share_id, max),
            ..Default::default()
        };
        let running = start_cfg_at(cfg, config_dir.join("config.toml"));
        Self {
            _tmp: tmp,
            root,
            config_dir,
            running,
        }
    }

    fn app(&self) -> &Arc<NotesApp> {
        &self.running.app
    }

    fn notes_root(&self) -> PathBuf {
        self.root.join("Notes")
    }

    fn local_notes_path(&self) -> PathBuf {
        self.config_dir.join("notes.json")
    }

    fn config_path(&self) -> PathBuf {
        self.config_dir.join("config.toml")
    }

    fn call(&self, req: &HttpRequest) -> HttpResponse {
        self.app().handle_http(req).expect("notes route handled")
    }
}

fn req(
    method: &str,
    sub: &str,
    query: &str,
    body: Option<Value>,
    auth: Option<&AuthContext>,
) -> HttpRequest {
    HttpRequest {
        method: method.into(),
        path: format!("/api/notes{sub}"),
        query: query.into(),
        headers: HashMap::new(),
        body: body
            .map(|v| serde_json::to_vec(&v).unwrap())
            .unwrap_or_default(),
        auth: auth.cloned(),
    }
}

fn write_req(path: &str, content: &str, base_hash: Option<&str>, auth: &AuthContext) -> HttpRequest {
    let mut body = json!({ "path": path, "content": content, "action_ms": 1111 });
    if let Some(h) = base_hash {
        body["base_hash"] = json!(h);
    }
    req("POST", "/write", "", Some(body), Some(auth))
}

fn read_req(path: &str, auth: &AuthContext) -> HttpRequest {
    req(
        "GET",
        "/read",
        &format!("path={}", encode(path)),
        None,
        Some(auth),
    )
}

fn list_req(prefix: &str, auth: &AuthContext) -> HttpRequest {
    req(
        "GET",
        "/list",
        &format!("prefix={}", encode(prefix)),
        None,
        Some(auth),
    )
}

fn search_req(q: &str, auth: &AuthContext) -> HttpRequest {
    req(
        "GET",
        "/search",
        &format!("q={}", encode(q)),
        None,
        Some(auth),
    )
}

fn encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            b' ' => "+".to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn body_json(resp: &HttpResponse) -> Value {
    serde_json::from_slice(&resp.body).unwrap_or(Value::Null)
}

fn list_paths(resp: &HttpResponse) -> Vec<String> {
    body_json(resp)["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["path"].as_str().map(str::to_string))
        .collect()
}

#[test]
fn manifest_and_config_defaults() {
    let app = NotesApp::new();
    let m = app.manifest();
    assert_eq!(m.name, "notes");
    assert!(!m.version.is_empty());
    assert!(!m.description.is_empty());
    assert_eq!(m.http_prefix, Some("/api/notes"));
    assert_eq!(m.ui_prefix, Some("/apps/notes"));
    assert_eq!(m.nav_label, "Notes");
    assert!(!m.nav_icon.is_empty());
    assert!(m.show_in_nav);
    for topic in [
        "notes.created",
        "notes.updated",
        "notes.deleted",
        "notes.renamed",
    ] {
        assert!(m.publishes.contains(&topic), "missing publish {topic}");
    }
    let cfg = NotesConfig::default();
    assert_eq!(cfg.folder, "Notes");
    assert_eq!(cfg.max_bytes(), 1_000_000);
}

#[test]
fn ui_route_serves_embedded_html_without_auth() {
    let fx = Fx::new(default_grants(), None, Some("s1"), None);
    for path in ["/apps/notes", "/apps/notes/", "/apps/notes/some/sub"] {
        let r = HttpRequest {
            method: "GET".into(),
            path: path.into(),
            query: String::new(),
            headers: HashMap::new(),
            body: Vec::new(),
            auth: None,
        };
        let resp = fx.app().handle_http(&r).unwrap();
        assert_eq!(resp.status, 200, "{path}");
        assert!(resp.content_type.contains("text/html"));
        assert_eq!(resp.body, NOTES_HTML.as_bytes());
        let html = String::from_utf8_lossy(&resp.body);
        assert!(html.contains("/api/notes/list"));
        assert!(html.contains("/api/notes/write"));
    }
}

#[test]
fn api_requires_non_empty_user_header_or_auth_context() {
    let fx = Fx::new(default_grants(), None, Some("s1"), None);
    // No auth at all.
    let anon = req("GET", "/list", "", None, None);
    assert_eq!(fx.call(&anon).status, 401);
    // Empty / whitespace header.
    for raw in ["", "   "] {
        let mut r = req("GET", "/list", "", None, None);
        r.headers
            .insert("x-bytehive-user".into(), raw.to_string());
        assert_eq!(fx.call(&r).status, 401);
    }
    // Empty username in req.auth falls back to header, still empty -> 401.
    let mut r = req("GET", "/list", "", None, None);
    r.auth = Some(user_ctx("", &[]));
    assert_eq!(fx.call(&r).status, 401);

    // Header-only authentication works (owner of the share has editor).
    let mut r = req("GET", "/list", "", None, None);
    r.headers
        .insert("x-bytehive-user".into(), "owner".into());
    r.headers
        .insert("x-bytehive-role".into(), "user".into());
    assert_eq!(fx.call(&r).status, 200);

    // Header-only admin works too.
    let mut r = search_req("x", &nobody());
    r.auth = None;
    r.headers
        .insert("x-bytehive-user".into(), "admin".into());
    r.headers
        .insert("x-bytehive-role".into(), "admin".into());
    assert_eq!(fx.call(&r).status, 200);

    // write with empty header -> 401
    let mut w = write_req("a.md", "hi", Some(""), &eve());
    w.auth = None;
    w.headers.insert("x-bytehive-user".into(), " ".into());
    assert_eq!(fx.call(&w).status, 401);
}

#[test]
fn create_list_read_hash_and_bus_created() {
    let fx = Fx::new(default_grants(), None, Some("s1"), None);
    let rx = fx.running.bus.sub("notes.created");
    let resp = fx.call(&write_req("hello.md", "# Hi\n", Some(""), &eve()));
    assert_eq!(resp.status, 200, "{:?}", body_json(&resp));
    let body = body_json(&resp);
    let expected_hash = blake3::hash(b"# Hi\n").to_hex().to_string();
    assert_eq!(hash_content(b"# Hi\n"), expected_hash);
    assert_eq!(body["ok"], true);
    assert_eq!(body["path"], "hello.md");
    assert_eq!(body["hash"], expected_hash);
    assert_eq!(body["size"], 5);
    assert_eq!(body["action_ms"], 1111);
    assert_eq!(body["created"], true);

    // Actual file lives under <share>/<folder>/<path>.
    assert_eq!(
        std::fs::read(fx.notes_root().join("hello.md")).unwrap(),
        b"# Hi\n"
    );

    // Bus event.
    let msg = rx.try_recv().expect("notes.created event");
    assert_eq!(msg.source, "notes");
    assert_eq!(msg.topic, "notes.created");
    assert_eq!(msg.payload["share_id"], "s1");
    assert_eq!(msg.payload["path"], "hello.md");
    assert_eq!(msg.payload["share_path"], "Notes/hello.md");
    assert_eq!(msg.payload["hash"], expected_hash);
    assert_eq!(msg.payload["size"], 5);
    assert_eq!(msg.payload["action_ms"], 1111);
    assert_eq!(msg.payload["user"], "eve");

    // List includes the note with required fields.
    let list = fx.call(&list_req("", &bob()));
    assert_eq!(list.status, 200);
    let lj = body_json(&list);
    let entries = lj["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    let e = &entries[0];
    assert_eq!(e["path"], "hello.md");
    assert_eq!(e["name"], "hello.md");
    assert_eq!(e["title"], "hello");
    assert_eq!(e["is_dir"], false);
    assert_eq!(e["size"], 5);
    assert!(e["modified_ms"].as_u64().unwrap() > 0);
    assert_eq!(e["mtime"].as_u64().unwrap(), e["modified_ms"].as_u64().unwrap() / 1000);
    assert_eq!(lj["notes"], lj["entries"]);

    // Read by viewer: content/hash/size/modified_ms + editable=false.
    let read = fx.call(&read_req("hello.md", &bob()));
    assert_eq!(read.status, 200);
    let rj = body_json(&read);
    assert_eq!(rj["path"], "hello.md");
    assert_eq!(rj["content"], "# Hi\n");
    assert_eq!(rj["hash"], expected_hash);
    assert_eq!(rj["size"], 5);
    assert!(rj["modified_ms"].as_u64().unwrap() > 0);
    assert_eq!(rj["editable"], false);

    // Read by editor: editable=true.
    let read_e = fx.call(&read_req("hello.md", &eve()));
    assert_eq!(body_json(&read_e)["editable"], true);
}

#[test]
fn write_existing_stale_or_missing_base_hash_returns_409_and_updates_when_matching() {
    let fx = Fx::new(default_grants(), None, Some("s1"), None);
    let created = fx.call(&write_req("note.md", "v1", Some(""), &eve()));
    assert_eq!(created.status, 200);
    let h1 = body_json(&created)["hash"].as_str().unwrap().to_string();

    let rx = fx.running.bus.sub("notes.updated");

    // Existing file + missing base_hash -> 409 with current content/hash.
    let c1 = fx.call(&write_req("note.md", "v2", None, &eve()));
    assert_eq!(c1.status, 409);
    let j1 = body_json(&c1);
    assert_eq!(j1["current_content"], "v1");
    assert_eq!(j1["current_hash"], h1);

    // Existing file + empty base_hash -> 409 too.
    let c2 = fx.call(&write_req("note.md", "v2", Some(""), &eve()));
    assert_eq!(c2.status, 409);
    assert_eq!(body_json(&c2)["current_hash"], h1);

    // Existing file + stale hash -> 409.
    let stale = "0".repeat(64);
    let c3 = fx.call(&write_req("note.md", "v2", Some(&stale), &eve()));
    assert_eq!(c3.status, 409);
    assert_eq!(body_json(&c3)["current_content"], "v1");
    assert_eq!(body_json(&c3)["current_hash"], h1);
    assert_eq!(std::fs::read(fx.notes_root().join("note.md")).unwrap(), b"v1");

    // Matching base_hash replaces atomically via tmp + rename.
    let ok = fx.call(&write_req("note.md", "v2", Some(&h1), &eve()));
    assert_eq!(ok.status, 200, "{:?}", body_json(&ok));
    let h2 = body_json(&ok)["hash"].as_str().unwrap().to_string();
    assert_eq!(h2, blake3::hash(b"v2").to_hex().to_string());
    assert_ne!(h1, h2);
    assert_eq!(body_json(&ok)["created"], false);
    assert_eq!(std::fs::read(fx.notes_root().join("note.md")).unwrap(), b"v2");

    let msg = rx.try_recv().expect("notes.updated event");
    assert_eq!(msg.topic, "notes.updated");
    assert_eq!(msg.payload["path"], "note.md");
    assert_eq!(msg.payload["share_path"], "Notes/note.md");
    assert_eq!(msg.payload["hash"], h2);

    // New (missing) file with a non-empty base_hash is a conflict.
    let missing = fx.call(&write_req("ghost.md", "x", Some(&h2), &eve()));
    assert_eq!(missing.status, 409);
    assert_eq!(body_json(&missing)["current_content"], "");
    assert_eq!(body_json(&missing)["current_hash"], "");
    assert!(!fx.notes_root().join("ghost.md").exists());

    // No temp files left behind.
    let names: Vec<String> = std::fs::read_dir(fx.notes_root())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["note.md"]);
}

#[test]
fn write_size_cap_returns_413() {
    let fx = Fx::new(default_grants(), None, Some("s1"), Some(10));
    let over = fx.call(&write_req("big.md", "12345678901", Some(""), &eve()));
    assert_eq!(over.status, 413);
    assert!(!fx.notes_root().join("big.md").exists());

    let ok = fx.call(&write_req("ok.md", "1234567890", Some(""), &eve()));
    assert_eq!(ok.status, 200);
    let h = body_json(&ok)["hash"].as_str().unwrap().to_string();

    // Over-cap update against a valid base hash must not touch the file.
    let over2 = fx.call(&write_req("ok.md", "12345678901", Some(&h), &eve()));
    assert_eq!(over2.status, 413);
    assert_eq!(std::fs::read(fx.notes_root().join("ok.md")).unwrap(), b"1234567890");
}

#[test]
fn concurrent_same_base_hash_writes_one_wins_one_409() {
    let fx = Fx::new(default_grants(), None, Some("s1"), None);
    let created = fx.call(&write_req("race.md", "base", Some(""), &eve()));
    assert_eq!(created.status, 200);
    let base_hash = body_json(&created)["hash"].as_str().unwrap().to_string();

    const N: usize = 8;
    let barrier = Arc::new(Barrier::new(N));
    let mut handles = Vec::new();
    for i in 0..N {
        let app = Arc::clone(fx.app());
        let auth = eve();
        let barrier = Arc::clone(&barrier);
        let base = base_hash.clone();
        handles.push(std::thread::spawn(move || {
            let content = format!("content-{i}");
            let r = write_req("race.md", &content, Some(&base), &auth);
            barrier.wait();
            let resp = app.handle_http(&r).unwrap();
            (resp.status, content, body_json(&resp))
        }));
    }
    let mut winners = Vec::new();
    let mut conflicts = Vec::new();
    for h in handles {
        let (status, content, _body) = h.join().unwrap();
        match status {
            200 => winners.push(content),
            409 => conflicts.push(content),
            other => panic!("unexpected status {other}"),
        }
    }
    assert_eq!(winners.len(), 1, "exactly one writer should win");
    assert_eq!(conflicts.len(), N - 1, "all others must get 409");

    let final_bytes = std::fs::read(fx.notes_root().join("race.md")).unwrap();
    assert_eq!(String::from_utf8(final_bytes).unwrap(), winners[0]);
    let read = fx.call(&read_req("race.md", &eve()));
    assert_eq!(body_json(&read)["hash"], hash_content(winners[0].as_bytes()));

    // No partial/temp files left behind.
    let names: Vec<String> = std::fs::read_dir(fx.notes_root())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["race.md"]);
}

#[test]
fn viewer_is_read_only_and_outsider_is_denied() {
    let fx = Fx::new(default_grants(), None, Some("s1"), None);
    assert_eq!(
        fx.call(&write_req("doc.md", "hello", Some(""), &eve())).status,
        200
    );

    // Viewer can list/read/search.
    assert_eq!(fx.call(&list_req("", &bob())).status, 200);
    let read = fx.call(&read_req("doc.md", &bob()));
    assert_eq!(read.status, 200);
    assert_eq!(body_json(&read)["editable"], false);
    assert_eq!(fx.call(&search_req("hello", &bob())).status, 200);

    // Viewer write/delete/mkdir -> 403.
    assert_eq!(
        fx.call(&write_req("doc.md", "hacked", None, &bob())).status,
        403
    );
    assert_eq!(
        fx.call(&write_req("new.md", "hacked", Some(""), &bob())).status,
        403
    );
    assert_eq!(
        fx.call(&req(
            "DELETE",
            "/delete",
            "path=doc.md",
            None,
            Some(&bob())
        ))
        .status,
        403
    );
    assert_eq!(
        fx.call(&req(
            "POST",
            "/mkdir",
            "",
            Some(json!({"path": "newdir"})),
            Some(&bob())
        ))
        .status,
        403
    );
    assert_eq!(
        std::fs::read(fx.notes_root().join("doc.md")).unwrap(),
        b"hello"
    );
    assert!(!fx.notes_root().join("new.md").exists());
    assert!(!fx.notes_root().join("newdir").exists());

    // Outsider -> 403 on list/read/search/write.
    assert_eq!(fx.call(&list_req("", &nobody())).status, 403);
    assert_eq!(fx.call(&read_req("doc.md", &nobody())).status, 403);
    assert_eq!(fx.call(&search_req("hello", &nobody())).status, 403);
    assert_eq!(
        fx.call(&write_req("doc.md", "x", None, &nobody())).status,
        403
    );

    // Owner and admin act as editors.
    let owner_read = fx.call(&read_req("doc.md", &owner()));
    assert_eq!(owner_read.status, 200);
    assert_eq!(body_json(&owner_read)["editable"], true);
    let admin_read = fx.call(&read_req("doc.md", &admin()));
    assert_eq!(admin_read.status, 200);
    assert_eq!(body_json(&admin_read)["editable"], true);
}

#[test]
fn editor_creates_folder_tree_on_write_and_viewer_cannot() {
    let fx = Fx::new(default_grants(), None, Some("s1"), None);
    let resp = fx.call(&write_req("sub/deep/note.md", "deep", Some(""), &eve()));
    assert_eq!(resp.status, 200, "{:?}", body_json(&resp));
    assert_eq!(
        std::fs::read(fx.notes_root().join("sub/deep/note.md")).unwrap(),
        b"deep"
    );
    assert!(fx.notes_root().join("sub/deep").is_dir());

    // Viewer cannot create directories through write.
    let v = fx.call(&write_req("viewer/sub/x.md", "nope", Some(""), &bob()));
    assert_eq!(v.status, 403);
    assert!(!fx.notes_root().join("viewer").exists());
}

#[test]
fn only_md_paths_and_safe_relpaths_are_accepted() {
    let fx = Fx::new(default_grants(), None, Some("s1"), None);
    for (path, expect) in [
        ("plain.txt", 400),
        ("../escape.md", 400),
        ("/abs.md", 400),
        ("sub/", 400),
        ("", 400),
        (".bh_filesync/x.md", 400),
        ("sub/.bh_filesync/x.md", 400),
        (".~lock.a.md", 400),
        ("a.md.tmp", 400),
    ] {
        let w = fx.call(&write_req(path, "x", Some(""), &eve()));
        assert_eq!(w.status, expect, "write {path:?}");
        let r = fx.call(&read_req(path, &eve()));
        assert_eq!(r.status, expect, "read {path:?}");
    }
    // Missing filename under valid .md path -> 404.
    let missing = fx.call(&read_req("does-not-exist.md", &eve()));
    assert_eq!(missing.status, 404);
    // Missing query params -> 400.
    assert_eq!(fx.call(&req("GET", "/read", "", None, Some(&eve()))).status, 400);
    assert_eq!(
        fx.call(&req("GET", "/list", "prefix=../x", None, Some(&eve()))).status,
        400
    );
    assert_eq!(
        fx.call(&req("GET", "/list", "prefix=.bh_filesync", None, Some(&eve())))
            .status,
        400
    );
    assert_eq!(
        fx.call(&req(
            "DELETE",
            "/delete",
            "path=../x.md",
            None,
            Some(&eve())
        ))
        .status,
        400
    );
    // Directory read -> 400 (not a note file).
    assert_eq!(
        fx.call(&write_req("dir/inside.md", "a", Some(""), &eve())).status,
        200
    );
    let dir_read = fx.call(&read_req("dir", &eve()));
    assert_eq!(dir_read.status, 400);
}

#[test]
fn symlinks_are_never_followed_and_bh_dir_is_rejected() {
    let fx = Fx::new(default_grants(), None, Some("s1"), None);
    std::fs::create_dir_all(fx.notes_root()).unwrap();
    let outside = TempDir::new().unwrap();
    std::fs::write(outside.path().join("secret.md"), b"SECRET").unwrap();
    std::fs::create_dir(outside.path().join("outdir")).unwrap();
    std::fs::write(outside.path().join("outdir/keep.md"), b"KEEP").unwrap();
    symlink(
        outside.path().join("secret.md"),
        fx.notes_root().join("link.md"),
    )
    .unwrap();
    symlink(
        outside.path().join("outdir"),
        fx.notes_root().join("linkdir"),
    )
    .unwrap();
    symlink(
        outside.path().join("secret.md"),
        fx.notes_root().join("steal.md"),
    )
    .unwrap();

    // Read/delete/update symlink -> 404, outside untouched.
    assert_eq!(fx.call(&read_req("link.md", &eve())).status, 404);
    assert_eq!(
        fx.call(&write_req("link.md", "pwned", Some(""), &eve())).status,
        404
    );
    assert_eq!(
        fx.call(&req(
            "DELETE",
            "/delete",
            "path=link.md",
            None,
            Some(&eve())
        ))
        .status,
        404
    );
    assert_eq!(std::fs::read(outside.path().join("secret.md")).unwrap(), b"SECRET");

    // Writing through a symlinked directory -> 404, outside untouched.
    let through = fx.call(&write_req("linkdir/new.md", "pwned", Some(""), &eve()));
    assert_eq!(through.status, 404);
    assert!(!outside.path().join("outdir/new.md").exists());
    assert_eq!(
        std::fs::read(outside.path().join("outdir/keep.md")).unwrap(),
        b"KEEP"
    );

    // List/search skip symlinks and .bh_filesync.
    std::fs::create_dir_all(fx.root.join("Notes/.bh_filesync")).unwrap();
    std::fs::write(fx.root.join("Notes/.bh_filesync/evil.md"), b"x").unwrap();
    let list = fx.call(&list_req("", &eve()));
    assert_eq!(list.status, 200);
    let paths = list_paths(&list);
    assert!(paths.is_empty(), "symlinks/bh dir leaked: {paths:?}");
    let search = fx.call(&search_req("SECRET", &eve()));
    assert_eq!(search.status, 200);
    assert!(body_json(&search)["results"].as_array().unwrap().is_empty());

    // Share root itself is opened through SafeRoot nofollow: symlinked share
    // path is rejected with an error, never traversed.
    let tmp = TempDir::new().unwrap();
    let real = tmp.path().join("real");
    std::fs::create_dir(&real).unwrap();
    std::fs::create_dir_all(real.join("Notes")).unwrap();
    std::fs::write(real.join("Notes/ok.md"), b"ok").unwrap();
    let link = tmp.path().join("link");
    symlink(&real, &link).unwrap();
    let cfg = FrameworkConfig {
        shares: vec![share_def("s1", "Docs", &link, "owner")],
        apps: notes_apps(None, Some("s1"), None),
        ..Default::default()
    };
    let running = start_cfg(cfg);
    let resp = running
        .app
        .handle_http(&req("GET", "/list", "", None, Some(&owner())))
        .unwrap();
    assert_ne!(resp.status, 200, "symlinked share root must be rejected");
    assert!(resp.status >= 400);
    let outside_read = running
        .app
        .handle_http(&read_req("ok.md", &owner()))
        .unwrap();
    assert_ne!(outside_read.status, 200);
}

#[test]
fn prefix_grants_filter_list_read_and_search() {
    let fx = Fx::new(default_grants(), None, Some("s1"), None);
    let grants = default_grants();
    assert!(grants.iter().any(|g| g.principal == "carol"));
    // carol has viewer on Notes/sub only.
    assert_eq!(
        fx.call(&write_req("top.md", "top secret", Some(""), &eve())).status,
        200
    );
    assert_eq!(
        fx.call(&write_req("sub/beta.md", "hello beta", Some(""), &eve())).status,
        200
    );
    assert_eq!(
        fx.call(&write_req("sub/deep/gamma.md", "hello gamma", Some(""), &eve())).status,
        200
    );

    // carol lists container Notes but sees only Notes/sub subtree.
    let list = fx.call(&list_req("", &carol()));
    assert_eq!(list.status, 200);
    let paths = list_paths(&list);
    assert!(paths.contains(&"sub".to_string()));
    assert!(paths.contains(&"sub/beta.md".to_string()));
    assert!(paths.contains(&"sub/deep/gamma.md".to_string()));
    assert!(!paths.contains(&"top.md".to_string()));

    // carol can read sub note, not top note.
    assert_eq!(fx.call(&read_req("sub/beta.md", &carol())).status, 200);
    assert_eq!(fx.call(&read_req("top.md", &carol())).status, 403);

    // carol search filters out top.md.
    let search = fx.call(&search_req("hello", &carol()));
    assert_eq!(search.status, 200);
    let results = body_json(&search)["results"].as_array().unwrap().clone();
    let rpaths: Vec<String> = results
        .iter()
        .filter_map(|r| r["path"].as_str().map(str::to_string))
        .collect();
    assert_eq!(
        rpaths,
        vec!["sub/beta.md".to_string(), "sub/deep/gamma.md".to_string()]
    );

    // Prefix listing restricts to subtree.
    let sub_list = fx.call(&list_req("sub", &eve()));
    assert_eq!(sub_list.status, 200);
    let sub_paths = list_paths(&sub_list);
    assert!(sub_paths.contains(&"sub/beta.md".to_string()));
    assert!(sub_paths.contains(&"sub/deep/gamma.md".to_string()));
    assert!(!sub_paths.contains(&"top.md".to_string()));
    assert!(!sub_paths.contains(&"sub".to_string()));
}

#[test]
fn list_filters_temp_lock_non_md_and_symlinks() {
    let fx = Fx::new(default_grants(), None, Some("s1"), None);
    std::fs::create_dir_all(fx.notes_root().join("sub")).unwrap();
    std::fs::write(fx.notes_root().join("a.md"), b"aaa").unwrap();
    std::fs::write(fx.notes_root().join("b.txt"), b"txt").unwrap();
    std::fs::write(fx.notes_root().join("sub/c.md"), b"ccc").unwrap();
    std::fs::write(fx.notes_root().join(".a.md.tmp-123"), b"tmp").unwrap();
    std::fs::write(fx.notes_root().join("a.md.tmp"), b"tmp").unwrap();
    std::fs::write(fx.notes_root().join(".~lock.a.md"), b"lock").unwrap();
    std::fs::write(fx.notes_root().join("weird\\name.md"), b"bs").unwrap();
    let outside = TempDir::new().unwrap();
    std::fs::write(outside.path().join("s.md"), b"secret").unwrap();
    symlink(outside.path().join("s.md"), fx.notes_root().join("link.md")).unwrap();

    let list = fx.call(&list_req("", &eve()));
    assert_eq!(list.status, 200);
    let paths = list_paths(&list);
    assert!(paths.contains(&"a.md".to_string()));
    assert!(paths.contains(&"weird\\name.md".to_string()));
    assert!(paths.contains(&"sub".to_string()));
    assert!(paths.contains(&"sub/c.md".to_string()));
    assert!(!paths.iter().any(|p| p.ends_with(".txt")));
    assert!(!paths.iter().any(|p| p.contains(".tmp")));
    assert!(!paths.iter().any(|p| p.contains(".~lock.")));
    assert!(!paths.iter().any(|p| p.ends_with("link.md")));

    // Backslash is a normal filename char (decision 9) and readable.
    let read = fx.call(&read_req("weird\\name.md", &eve()));
    assert_eq!(read.status, 200);
    assert_eq!(body_json(&read)["content"], "bs");

    // Dir entry metadata present.
    let j = body_json(&list);
    let sub = j["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["path"] == "sub")
        .unwrap();
    assert_eq!(sub["is_dir"], true);
    assert_eq!(sub["title"], "sub");
    assert!(sub["modified_ms"].as_u64().is_some());
}

#[test]
fn search_matches_name_and_content_case_insensitively_and_caps_at_100() {
    let fx = Fx::new(default_grants(), None, Some("s1"), None);
    assert_eq!(
        fx.call(&write_req("alpha.md", "Hello World", Some(""), &eve())).status,
        200
    );
    assert_eq!(
        fx.call(&write_req("sub/Beta.md", "unrelated body", Some(""), &eve())).status,
        200
    );
    assert_eq!(
        fx.call(&write_req("sub/gamma.md", "another hello here", Some(""), &eve())).status,
        200
    );

    // Name match (case-insensitive query).
    let by_name = fx.call(&search_req("ALPHA", &bob()));
    assert_eq!(by_name.status, 200);
    let results = body_json(&by_name)["results"].as_array().unwrap().clone();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["path"], "alpha.md");
    assert_eq!(results[0]["match"], "name");

    // Content match, bounded/case-insensitive.
    let by_content = fx.call(&search_req("hello", &bob()));
    assert_eq!(by_content.status, 200);
    let mut paths: Vec<String> = body_json(&by_content)["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["path"].as_str().unwrap().to_string())
        .collect();
    paths.sort();
    assert_eq!(
        paths,
        vec!["alpha.md".to_string(), "sub/gamma.md".to_string()]
    );

    // Empty query -> 400.
    assert_eq!(fx.call(&search_req("", &bob())).status, 400);
    assert_eq!(fx.call(&req("GET", "/search", "", None, Some(&bob()))).status, 400);

    // 105 matching notes -> max 100 results and truncated=true.
    let dir = fx.notes_root().join("bulk");
    std::fs::create_dir_all(&dir).unwrap();
    for i in 0..105 {
        std::fs::write(
            dir.join(format!("bulk-{i:03}.md")),
            format!("bulk match {i}"),
        )
        .unwrap();
    }
    let capped = fx.call(&search_req("bulk", &eve()));
    assert_eq!(capped.status, 200);
    let cj = body_json(&capped);
    assert_eq!(cj["results"].as_array().unwrap().len(), 100);
    assert_eq!(cj["truncated"], true);
}

#[test]
fn delete_is_editor_only_and_publishes_event() {
    let fx = Fx::new(default_grants(), None, Some("s1"), None);
    assert_eq!(
        fx.call(&write_req("gone.md", "bye", Some(""), &eve())).status,
        200
    );
    let rx = fx.running.bus.sub("notes.deleted");
    let del = fx.call(&req(
        "DELETE",
        "/delete",
        "path=gone.md",
        None,
        Some(&eve()),
    ));
    assert_eq!(del.status, 200);
    assert_eq!(body_json(&del)["ok"], true);
    assert!(!fx.notes_root().join("gone.md").exists());
    let msg = rx.try_recv().expect("notes.deleted event");
    assert_eq!(msg.topic, "notes.deleted");
    assert_eq!(msg.payload["share_id"], "s1");
    assert_eq!(msg.payload["path"], "gone.md");
    assert_eq!(msg.payload["share_path"], "Notes/gone.md");

    // Deleting again -> 404.
    let again = fx.call(&req(
        "DELETE",
        "/delete",
        "path=gone.md",
        None,
        Some(&eve()),
    ));
    assert_eq!(again.status, 404);
    // Read after delete -> 404.
    assert_eq!(fx.call(&read_req("gone.md", &eve())).status, 404);
}

#[test]
fn delete_moves_note_to_share_trash_and_can_be_restored() {
    let fx = Fx::new(default_grants(), None, Some("s1"), None);
    assert_eq!(
        fx.call(&write_req("trashed.md", "keep me", Some(""), &eve())).status,
        200
    );
    let rx = fx.running.bus.sub("notes.deleted");
    let del = fx.call(&req(
        "DELETE",
        "/delete",
        "path=trashed.md",
        None,
        Some(&eve()),
    ));
    assert_eq!(del.status, 200, "{:?}", body_json(&del));
    assert!(!fx.notes_root().join("trashed.md").exists());
    let listing = fx.call(&list_req("", &eve()));
    assert_eq!(listing.status, 200);
    assert!(!list_paths(&listing).iter().any(|p| p == "trashed.md"));
    let msg = rx.try_recv().expect("notes.deleted event");
    assert_eq!(msg.topic, "notes.deleted");

    let trash = TrashManager::new(fx.root.clone(), None);
    let entries = trash.list_trash();
    assert_eq!(entries.len(), 1);
    assert_eq!(
        entries[0].original_path,
        PathBuf::from("Notes/trashed.md")
    );
    assert_eq!(entries[0].deleted_by, "eve");
    assert!(!entries[0].is_dir);
    assert!(fx
        .root
        .join(".bh_filesync/trash")
        .join(&entries[0].id)
        .is_dir());

    trash
        .restore_entry(&entries[0].id)
        .expect("restore from trash");
    assert_eq!(
        std::fs::read_to_string(fx.notes_root().join("trashed.md")).unwrap(),
        "keep me"
    );
    assert!(trash.list_trash().is_empty());
}

#[test]
fn delete_trash_failure_preserves_note_and_returns_error() {
    let fx = Fx::new(default_grants(), None, Some("s1"), None);
    assert_eq!(
        fx.call(&write_req("precious.md", "do not lose", Some(""), &eve()))
            .status,
        200
    );
    // Block the trash directory with a regular file so moving to trash fails.
    std::fs::create_dir_all(fx.root.join(".bh_filesync")).unwrap();
    std::fs::write(fx.root.join(".bh_filesync/trash"), b"blocker").unwrap();

    let rx = fx.running.bus.sub("notes.deleted");
    let del = fx.call(&req(
        "DELETE",
        "/delete",
        "path=precious.md",
        None,
        Some(&eve()),
    ));
    assert_eq!(del.status, 500, "{:?}", body_json(&del));
    assert_eq!(
        std::fs::read_to_string(fx.notes_root().join("precious.md")).unwrap(),
        "do not lose"
    );
    assert!(
        rx.try_recv().is_err(),
        "failed delete must not publish notes.deleted"
    );
}

fn has_grant(grants: &[GrantDef], share_id: &str, principal: &str, prefix: &str) -> bool {
    grants.iter().any(|g| {
        g.share_id == share_id && g.principal == principal && g.prefix == prefix
    })
}

#[test]
fn delete_revokes_acl_grants_for_note_and_descendants_and_persists() {
    let grants = vec![
        grant("s1", "user", "eve", "editor", "Notes/sub"),
        grant("s1", "user", "bob", "viewer", "Notes/sub/gone.md"),
        grant(
            "s1",
            "user",
            "carol",
            "viewer",
            "Notes/sub/gone.md/child.md",
        ),
        grant("s1", "user", "dave", "viewer", "Notes/sub/gone.mdx"),
        grant("s1", "user", "frank", "viewer", "Notes/sub/keep.md"),
        grant("s1", "user", "grace", "viewer", ""),
        grant("s2", "user", "bob", "viewer", "Notes/sub/gone.md"),
    ];
    let fx = Fx::new(grants, None, Some("s1"), None);
    std::fs::create_dir_all(fx.notes_root().join("sub")).unwrap();
    std::fs::write(fx.notes_root().join("sub/gone.md"), b"bye").unwrap();

    let del = fx.call(&req(
        "DELETE",
        "/delete",
        "path=sub/gone.md",
        None,
        Some(&owner()),
    ));
    assert_eq!(del.status, 200, "{:?}", body_json(&del));
    assert!(!fx.notes_root().join("sub/gone.md").exists());

    let store = fx
        .app()
        .state
        .read()
        .as_ref()
        .unwrap()
        .share_store
        .clone();
    let live = store.grants_for_share("s1");
    assert!(!has_grant(&live, "s1", "bob", "Notes/sub/gone.md"));
    assert!(!has_grant(
        &live,
        "s1",
        "carol",
        "Notes/sub/gone.md/child.md"
    ));
    assert!(has_grant(&live, "s1", "eve", "Notes/sub"));
    assert!(has_grant(&live, "s1", "dave", "Notes/sub/gone.mdx"));
    assert!(has_grant(&live, "s1", "frank", "Notes/sub/keep.md"));
    assert!(has_grant(&live, "s1", "grace", ""));
    assert!(has_grant(
        &store.grants_for_share("s2"),
        "s2",
        "bob",
        "Notes/sub/gone.md"
    ));

    let persisted =
        FrameworkConfig::from_toml(&std::fs::read_to_string(fx.config_path()).unwrap()).unwrap();
    assert!(!has_grant(
        &persisted.grants,
        "s1",
        "bob",
        "Notes/sub/gone.md"
    ));
    assert!(!has_grant(
        &persisted.grants,
        "s1",
        "carol",
        "Notes/sub/gone.md/child.md"
    ));
    assert!(has_grant(&persisted.grants, "s1", "eve", "Notes/sub"));
    assert!(has_grant(&persisted.grants, "s1", "dave", "Notes/sub/gone.mdx"));
    assert!(has_grant(&persisted.grants, "s1", "frank", "Notes/sub/keep.md"));
    assert!(has_grant(&persisted.grants, "s1", "grace", ""));
    assert!(has_grant(
        &persisted.grants,
        "s2",
        "bob",
        "Notes/sub/gone.md"
    ));
}

#[test]
fn rename_moves_acl_grants_for_note_and_descendants_and_persists() {
    let grants = vec![
        grant("s1", "user", "eve", "editor", "Notes/sub"),
        grant("s1", "user", "bob", "viewer", "Notes/sub/old.md"),
        grant(
            "s1",
            "user",
            "carol",
            "viewer",
            "Notes/sub/old.md/child.md",
        ),
        grant("s1", "user", "dave", "viewer", "Notes/sub/old.mdx"),
        grant("s1", "user", "frank", "viewer", "Notes/sub/keep.md"),
        grant("s2", "user", "bob", "viewer", "Notes/sub/old.md"),
    ];
    let fx = Fx::new(grants, None, Some("s1"), None);
    std::fs::create_dir_all(fx.notes_root().join("sub")).unwrap();
    std::fs::write(fx.notes_root().join("sub/old.md"), b"body").unwrap();
    let rx = fx.running.bus.sub("notes.renamed");

    let resp = fx.call(&rename_req("sub/old.md", "Renamed", Some(2222), &eve()));
    assert_eq!(resp.status, 200, "{:?}", body_json(&resp));
    assert!(!fx.notes_root().join("sub/old.md").exists());
    assert_eq!(
        std::fs::read_to_string(fx.notes_root().join("sub/Renamed.md")).unwrap(),
        "body"
    );
    let msg = rx.try_recv().expect("notes.renamed event");
    assert_eq!(msg.payload["path"], "sub/Renamed.md");
    assert_eq!(msg.payload["share_path"], "Notes/sub/Renamed.md");

    let store = fx
        .app()
        .state
        .read()
        .as_ref()
        .unwrap()
        .share_store
        .clone();
    let live = store.grants_for_share("s1");
    assert!(!has_grant(&live, "s1", "bob", "Notes/sub/old.md"));
    assert!(!has_grant(
        &live,
        "s1",
        "carol",
        "Notes/sub/old.md/child.md"
    ));
    assert!(has_grant(&live, "s1", "bob", "Notes/sub/Renamed.md"));
    assert!(has_grant(
        &live,
        "s1",
        "carol",
        "Notes/sub/Renamed.md/child.md"
    ));
    assert!(has_grant(&live, "s1", "eve", "Notes/sub"));
    assert!(has_grant(&live, "s1", "dave", "Notes/sub/old.mdx"));
    assert!(has_grant(&live, "s1", "frank", "Notes/sub/keep.md"));
    assert!(has_grant(
        &store.grants_for_share("s2"),
        "s2",
        "bob",
        "Notes/sub/old.md"
    ));

    let persisted =
        FrameworkConfig::from_toml(&std::fs::read_to_string(fx.config_path()).unwrap()).unwrap();
    assert!(!has_grant(&persisted.grants, "s1", "bob", "Notes/sub/old.md"));
    assert!(!has_grant(
        &persisted.grants,
        "s1",
        "carol",
        "Notes/sub/old.md/child.md"
    ));
    assert!(has_grant(
        &persisted.grants,
        "s1",
        "bob",
        "Notes/sub/Renamed.md"
    ));
    assert!(has_grant(
        &persisted.grants,
        "s1",
        "carol",
        "Notes/sub/Renamed.md/child.md"
    ));
    assert!(has_grant(&persisted.grants, "s1", "eve", "Notes/sub"));
    assert!(has_grant(&persisted.grants, "s1", "dave", "Notes/sub/old.mdx"));
    assert!(has_grant(&persisted.grants, "s1", "frank", "Notes/sub/keep.md"));
    assert!(has_grant(
        &persisted.grants,
        "s2",
        "bob",
        "Notes/sub/old.md"
    ));
}

#[test]
fn rename_collision_is_atomic_and_does_not_overwrite_existing_destination() {
    let fx = Fx::new(default_grants(), None, Some("s1"), None);
    assert_eq!(
        fx.call(&write_req("src.md", "source", Some(""), &eve())).status,
        200
    );
    assert_eq!(
        fx.call(&write_req("dst.md", "destination", Some(""), &eve())).status,
        200
    );
    let rx = fx.running.bus.sub("notes.renamed");

    let resp = fx.call(&rename_req("src.md", "dst", None, &eve()));
    assert_eq!(resp.status, 409);
    assert_eq!(body_json(&resp), json!({ "error": "name taken" }));
    assert_eq!(std::fs::read(fx.notes_root().join("src.md")).unwrap(), b"source");
    assert_eq!(
        std::fs::read(fx.notes_root().join("dst.md")).unwrap(),
        b"destination"
    );
    assert!(rx.try_recv().is_err());
}

#[test]
fn rename_rolls_back_when_acl_persist_fails() {
    let grants = vec![
        grant("s1", "user", "eve", "editor", ""),
        grant("s1", "user", "bob", "viewer", "Notes/old.md"),
    ];
    let fx = Fx::new(grants, None, Some("s1"), None);
    assert_eq!(
        fx.call(&write_req("old.md", "keep", Some(""), &eve())).status,
        200
    );
    let rx = fx.running.bus.sub("notes.renamed");
    // Make the ShareStore config path unreadable/unwritable (a directory) so
    // rename_prefixes fails to persist.
    std::fs::create_dir_all(fx.config_path()).unwrap();

    let resp = fx.call(&rename_req("old.md", "moved", None, &eve()));
    assert_eq!(resp.status, 500, "{:?}", body_json(&resp));
    assert_eq!(std::fs::read(fx.notes_root().join("old.md")).unwrap(), b"keep");
    assert!(!fx.notes_root().join("moved.md").exists());
    assert!(rx.try_recv().is_err(), "failed rename must not publish notes.renamed");

    let store = fx
        .app()
        .state
        .read()
        .as_ref()
        .unwrap()
        .share_store
        .clone();
    let live = store.grants_for_share("s1");
    assert!(has_grant(&live, "s1", "bob", "Notes/old.md"));
    assert!(!has_grant(&live, "s1", "bob", "Notes/moved.md"));
}

#[test]
fn delete_restores_note_when_acl_persist_fails() {
    let grants = vec![
        grant("s1", "user", "eve", "editor", ""),
        grant("s1", "user", "bob", "viewer", "Notes/keep.md"),
    ];
    let fx = Fx::new(grants, None, Some("s1"), None);
    assert_eq!(
        fx.call(&write_req("keep.md", "precious", Some(""), &eve())).status,
        200
    );
    let rx = fx.running.bus.sub("notes.deleted");
    // Force revoke_prefixes persistence to fail.
    std::fs::create_dir_all(fx.config_path()).unwrap();

    let resp = fx.call(&req(
        "DELETE",
        "/delete",
        "path=keep.md",
        None,
        Some(&eve()),
    ));
    assert_eq!(resp.status, 500, "{:?}", body_json(&resp));
    assert_eq!(
        std::fs::read(fx.notes_root().join("keep.md")).unwrap(),
        b"precious"
    );
    assert!(rx.try_recv().is_err(), "failed delete must not publish notes.deleted");

    let store = fx
        .app()
        .state
        .read()
        .as_ref()
        .unwrap()
        .share_store
        .clone();
    let live = store.grants_for_share("s1");
    assert!(has_grant(&live, "s1", "bob", "Notes/keep.md"));
    let trash = TrashManager::new(fx.root.clone(), None);
    assert!(trash.list_trash().is_empty());
}

fn rename_req(old_path: &str, name: &str, action_ms: Option<u64>, auth: &AuthContext) -> HttpRequest {
    let mut body = json!({ "path": old_path, "name": name });
    if let Some(ms) = action_ms {
        body["action_ms"] = json!(ms);
    }
    req("POST", "/rename", "", Some(body), Some(auth))
}

#[test]
fn rename_moves_note_in_same_folder_and_publishes_event() {
    let fx = Fx::new(default_grants(), None, Some("s1"), None);
    assert_eq!(
        fx.call(&write_req("old.md", "# Content\n", Some(""), &eve())).status,
        200
    );
    let rx = fx.running.bus.sub("notes.renamed");

    let resp = fx.call(&rename_req("old.md", "My Note", Some(2222), &eve()));
    assert_eq!(resp.status, 200, "{:?}", body_json(&resp));
    let body = body_json(&resp);
    assert_eq!(body["ok"], true);
    assert_eq!(body["old_path"], "old.md");
    assert_eq!(body["path"], "My Note.md");
    assert_eq!(body["name"], "My Note.md");
    assert_eq!(body["title"], "My Note");
    assert_eq!(body["action_ms"], 2222);

    assert!(!fx.notes_root().join("old.md").exists());
    assert_eq!(
        std::fs::read(fx.notes_root().join("My Note.md")).unwrap(),
        b"# Content\n"
    );

    let msg = rx.try_recv().expect("notes.renamed event");
    assert_eq!(msg.source, "notes");
    assert_eq!(msg.topic, "notes.renamed");
    assert_eq!(msg.payload["share_id"], "s1");
    assert_eq!(msg.payload["path"], "My Note.md");
    assert_eq!(msg.payload["old_path"], "old.md");
    assert_eq!(msg.payload["share_path"], "Notes/My Note.md");
    assert_eq!(msg.payload["old_share_path"], "Notes/old.md");
    assert_eq!(msg.payload["action_ms"], 2222);
    assert_eq!(msg.payload["user"], "eve");
}

#[test]
fn rename_handles_md_suffix_and_nested_folders() {
    let fx = Fx::new(default_grants(), None, Some("s1"), None);
    assert_eq!(
        fx.call(&write_req("sub/old.md", "nested", Some(""), &eve())).status,
        200
    );
    // Supplied name already ends with .md -> not doubled, folder kept.
    let with_ext = fx.call(&rename_req("sub/old.md", "Ideas.md", None, &eve()));
    assert_eq!(with_ext.status, 200, "{:?}", body_json(&with_ext));
    let j = body_json(&with_ext);
    assert_eq!(j["old_path"], "sub/old.md");
    assert_eq!(j["path"], "sub/Ideas.md");
    assert_eq!(j["name"], "Ideas.md");
    assert_eq!(j["title"], "Ideas");
    assert!(fx.notes_root().join("sub/Ideas.md").is_file());
    assert!(!fx.notes_root().join("sub/old.md").exists());
    assert!(!fx.notes_root().join("sub/Ideas.md.md").exists());

    // Without .md suffix, still stays in the same nested folder.
    let no_ext = fx.call(&rename_req("sub/Ideas.md", "  Renamed Note  ", None, &eve()));
    assert_eq!(no_ext.status, 200, "{:?}", body_json(&no_ext));
    assert_eq!(body_json(&no_ext)["path"], "sub/Renamed Note.md");
    assert!(fx.notes_root().join("sub/Renamed Note.md").is_file());
    assert_eq!(
        std::fs::read(fx.notes_root().join("sub/Renamed Note.md")).unwrap(),
        b"nested"
    );
}

#[test]
fn rename_same_name_is_idempotent_noop() {
    let fx = Fx::new(default_grants(), None, Some("s1"), None);
    assert_eq!(
        fx.call(&write_req("same.md", "body", Some(""), &eve())).status,
        200
    );
    let before_mtime = std::fs::metadata(fx.notes_root().join("same.md"))
        .unwrap()
        .modified()
        .unwrap();
    let rx = fx.running.bus.sub("notes.renamed");

    // Name given without .md resolves to the exact same path.
    let resp = fx.call(&rename_req("same.md", "same", Some(3333), &eve()));
    assert_eq!(resp.status, 200, "{:?}", body_json(&resp));
    let j = body_json(&resp);
    assert_eq!(j["ok"], true);
    assert_eq!(j["old_path"], "same.md");
    assert_eq!(j["path"], "same.md");
    assert_eq!(j["name"], "same.md");
    assert_eq!(j["title"], "same");
    assert_eq!(j["action_ms"], 3333);

    let after_mtime = std::fs::metadata(fx.notes_root().join("same.md"))
        .unwrap()
        .modified()
        .unwrap();
    assert_eq!(before_mtime, after_mtime);
    assert_eq!(
        std::fs::read(fx.notes_root().join("same.md")).unwrap(),
        b"body"
    );
    assert!(rx.try_recv().is_err(), "no-op rename must not publish an event");
}

#[test]
fn rename_collision_returns_409_and_keeps_source() {
    let fx = Fx::new(default_grants(), None, Some("s1"), None);
    assert_eq!(
        fx.call(&write_req("a.md", "A", Some(""), &eve())).status,
        200
    );
    assert_eq!(
        fx.call(&write_req("b.md", "B", Some(""), &eve())).status,
        200
    );
    std::fs::create_dir_all(fx.notes_root().join("dir.md")).unwrap();

    let resp = fx.call(&rename_req("a.md", "b", None, &eve()));
    assert_eq!(resp.status, 409);
    assert_eq!(body_json(&resp), json!({ "error": "name taken" }));
    assert_eq!(std::fs::read(fx.notes_root().join("a.md")).unwrap(), b"A");
    assert_eq!(std::fs::read(fx.notes_root().join("b.md")).unwrap(), b"B");

    // Any existing destination entry (including directories) conflicts.
    let dir_resp = fx.call(&rename_req("a.md", "dir", None, &eve()));
    assert_eq!(dir_resp.status, 409);
    assert_eq!(body_json(&dir_resp), json!({ "error": "name taken" }));
    assert!(fx.notes_root().join("a.md").is_file());
}

#[test]
fn rename_validates_names_paths_and_source_kind() {
    let fx = Fx::new(default_grants(), None, Some("s1"), None);
    assert_eq!(
        fx.call(&write_req("src.md", "x", Some(""), &eve())).status,
        200
    );
    std::fs::create_dir_all(fx.notes_root().join("dir.md")).unwrap();

    // Invalid JSON -> 400.
    let bad_json = fx.call(&req(
        "POST",
        "/rename",
        "",
        Some(json!({ "path": "src.md" })),
        Some(&eve()),
    ));
    assert_eq!(bad_json.status, 400);
    let raw_bad = fx.call(&HttpRequest {
        method: "POST".into(),
        path: "/api/notes/rename".into(),
        query: String::new(),
        headers: HashMap::new(),
        body: b"not-json".to_vec(),
        auth: Some(eve()),
    });
    assert_eq!(raw_bad.status, 400);

    for bad_name in [
        "",
        "   ",
        ".",
        "..",
        "a/b",
        ".md",
        "a\u{0007}b",
        ".~lock.src",
    ] {
        let resp = fx.call(&rename_req("src.md", bad_name, None, &eve()));
        assert_eq!(resp.status, 400, "name {bad_name:?}");
    }
    let too_long = "a".repeat(253); // 253 + ".md" = 256 bytes > 255
    assert_eq!(
        fx.call(&rename_req("src.md", &too_long, None, &eve())).status,
        400
    );

    // Invalid source paths -> 400.
    for bad_path in ["", "src.txt", "../src.md", "/src.md", ".bh_filesync/src.md"] {
        let resp = fx.call(&rename_req(bad_path, "New", None, &eve()));
        assert_eq!(resp.status, 400, "path {bad_path:?}");
    }

    // Missing source -> 404; symlink source -> 404; directory source -> 400.
    assert_eq!(
        fx.call(&rename_req("missing.md", "New", None, &eve())).status,
        404
    );
    let outside = TempDir::new().unwrap();
    std::fs::write(outside.path().join("target.md"), b"outside").unwrap();
    symlink(
        outside.path().join("target.md"),
        fx.notes_root().join("link.md"),
    )
    .unwrap();
    assert_eq!(
        fx.call(&rename_req("link.md", "New", None, &eve())).status,
        404
    );
    assert_eq!(
        fx.call(&rename_req("dir.md", "New", None, &eve())).status,
        400
    );
    assert_eq!(body_json(&fx.call(&rename_req("dir.md", "New", None, &eve())))["error"], "is a directory");
    assert!(fx.notes_root().join("src.md").is_file());
    assert_eq!(
        std::fs::read(outside.path().join("target.md")).unwrap(),
        b"outside"
    );
}

#[test]
fn rename_permissions_require_write_on_source_and_destination() {
    // Viewer on the notes folder cannot rename.
    let fx = Fx::new(default_grants(), None, Some("s1"), None);
    assert_eq!(
        fx.call(&write_req("perm.md", "x", Some(""), &eve())).status,
        200
    );
    assert_eq!(
        fx.call(&rename_req("perm.md", "Renamed", None, &bob())).status,
        403
    );
    // Carol has a viewer grant on Notes/sub only.
    std::fs::create_dir_all(fx.notes_root().join("sub")).unwrap();
    std::fs::write(fx.notes_root().join("sub/c.md"), b"c").unwrap();
    assert_eq!(
        fx.call(&rename_req("sub/c.md", "Renamed", None, &carol())).status,
        403
    );
    assert!(fx.notes_root().join("perm.md").is_file());
    assert!(fx.notes_root().join("sub/c.md").is_file());

    // Editor with write on the exact source path only has no write on the
    // destination sibling path -> 403.
    let grants = vec![grant("s1", "user", "eve", "editor", "Notes/sub/old.md")];
    let fx2 = Fx::new(grants, None, Some("s1"), None);
    std::fs::create_dir_all(fx2.notes_root().join("sub")).unwrap();
    std::fs::write(fx2.notes_root().join("sub/old.md"), b"old").unwrap();
    let denied = fx2.call(&rename_req("sub/old.md", "new", None, &eve()));
    assert_eq!(denied.status, 403);
    assert!(fx2.notes_root().join("sub/old.md").is_file());
    assert!(!fx2.notes_root().join("sub/new.md").exists());
}

#[test]
fn local_mode_unset_and_empty_share_id_store_next_to_config() {
    for share_id in [None, Some(""), Some("   ")] {
        let fx = Fx::new(default_grants(), Some("Ignored/Notes"), share_id, None);
        assert!(!fx.local_notes_path().exists());

        // Any authenticated user (bob has only viewer in grants) acts as editor.
        let w = fx.call(&write_req("hello.md", "# hi\n", Some(""), &bob()));
        assert_eq!(w.status, 200, "share_id={share_id:?} {:?}", body_json(&w));
        let wj = body_json(&w);
        assert_eq!(wj["ok"], true);
        assert_eq!(wj["path"], "hello.md");
        assert_eq!(wj["created"], true);

        // Stored in notes.json next to the config path; nothing in the share.
        assert!(fx.local_notes_path().is_file());
        assert!(!fx.root.join("Ignored").exists());
        assert!(!fx.root.join("Notes").exists());
        assert!(!fx.root.join("Ignored/Notes").exists());

        let store: Value =
            serde_json::from_slice(&std::fs::read(fx.local_notes_path()).unwrap()).unwrap();
        assert_eq!(store["version"], 1);
        assert_eq!(store["notes"]["hello.md"]["content"], "# hi\n");
        assert!(store["notes"]["hello.md"]["modified_ms"].as_u64().unwrap() > 0);
        assert_eq!(store["folders"], json!({}));

        let read = fx.call(&read_req("hello.md", &eve()));
        assert_eq!(read.status, 200, "{:?}", body_json(&read));
        let rj = body_json(&read);
        assert_eq!(rj["content"], "# hi\n");
        assert_eq!(rj["editable"], true);
        assert_eq!(rj["role"], "editor");
        assert_eq!(rj["path"], "hello.md");
        assert_eq!(rj["hash"], hash_content(b"# hi\n"));

        let list = fx.call(&list_req("", &carol()));
        assert_eq!(list.status, 200);
        assert_eq!(list_paths(&list), vec!["hello.md".to_string()]);
    }
}

#[test]
fn local_crud_mkdir_rename_search_and_bus_events() {
    let fx = Fx::new(default_grants(), None, None, None);
    let created_rx = fx.running.bus.sub("notes.created");
    let updated_rx = fx.running.bus.sub("notes.updated");
    let deleted_rx = fx.running.bus.sub("notes.deleted");
    let renamed_rx = fx.running.bus.sub("notes.renamed");

    // Unauthenticated -> 401 on local mode too.
    let anon = req("GET", "/list", "", None, None);
    assert_eq!(fx.call(&anon).status, 401);

    // Create nested note; ancestors are auto-created as folders.
    let w = fx.call(&write_req("sub/idea.md", "# idea\n", Some(""), &bob()));
    assert_eq!(w.status, 200, "{:?}", body_json(&w));
    let wj = body_json(&w);
    let h1 = wj["hash"].as_str().unwrap().to_string();
    assert_eq!(wj["created"], true);
    assert_eq!(wj["path"], "sub/idea.md");
    assert_eq!(wj["size"], 7);
    assert_eq!(wj["action_ms"], 1111);
    assert_eq!(h1, hash_content(b"# idea\n"));

    let msg = created_rx.try_recv().expect("notes.created local event");
    assert_eq!(msg.source, "notes");
    assert_eq!(msg.topic, "notes.created");
    assert_eq!(msg.payload["share_id"], "local");
    assert_eq!(msg.payload["path"], "sub/idea.md");
    assert_eq!(msg.payload["hash"], h1);
    assert_eq!(msg.payload["size"], 7);
    assert_eq!(msg.payload["action_ms"], 1111);
    assert_eq!(msg.payload["user"], "bob");

    let mut store: Value =
        serde_json::from_slice(&std::fs::read(fx.local_notes_path()).unwrap()).unwrap();
    assert_eq!(store["notes"]["sub/idea.md"]["content"], "# idea\n");
    let idea_ms = store["notes"]["sub/idea.md"]["modified_ms"]
        .as_u64()
        .unwrap();
    assert!(store["folders"]["sub"]["modified_ms"].as_u64().is_some());

    // Read by any authenticated user is editable.
    let read = fx.call(&read_req("sub/idea.md", &carol()));
    assert_eq!(read.status, 200);
    let rj = body_json(&read);
    assert_eq!(rj["content"], "# idea\n");
    assert_eq!(rj["editable"], true);
    assert_eq!(rj["role"], "editor");
    assert_eq!(rj["hash"], h1);
    assert_eq!(rj["modified_ms"], idea_ms);

    // Optimistic concurrency: missing/stale base_hash -> 409; matching updates.
    let missing_base = fx.call(&write_req("sub/idea.md", "v2", None, &bob()));
    assert_eq!(missing_base.status, 409);
    assert_eq!(body_json(&missing_base)["current_content"], "# idea\n");
    assert_eq!(body_json(&missing_base)["current_hash"], h1);
    let stale = "0".repeat(64);
    let stale_resp = fx.call(&write_req("sub/idea.md", "v2", Some(&stale), &bob()));
    assert_eq!(stale_resp.status, 409);
    assert_eq!(body_json(&stale_resp)["current_content"], "# idea\n");

    let updated = fx.call(&write_req("sub/idea.md", "v2 updated", Some(&h1), &bob()));
    assert_eq!(updated.status, 200, "{:?}", body_json(&updated));
    let uj = body_json(&updated);
    assert_eq!(uj["created"], false);
    assert_eq!(uj["path"], "sub/idea.md");
    assert_eq!(uj["hash"], hash_content(b"v2 updated"));
    let msg = updated_rx.try_recv().expect("notes.updated local event");
    assert_eq!(msg.topic, "notes.updated");
    assert_eq!(msg.payload["share_id"], "local");
    assert_eq!(msg.payload["path"], "sub/idea.md");
    assert_eq!(msg.payload["user"], "bob");
    let updated_ms = {
        let store: Value =
            serde_json::from_slice(&std::fs::read(fx.local_notes_path()).unwrap()).unwrap();
        store["notes"]["sub/idea.md"]["modified_ms"].as_u64().unwrap()
    };

    // Another nested note.
    assert_eq!(
        fx.call(&write_req("sub/deep/gamma.md", "hello gamma", Some(""), &eve())).status,
        200
    );

    // List: dirs first then path, exact fields.
    let list = fx.call(&list_req("", &eve()));
    assert_eq!(list.status, 200);
    assert_eq!(
        list_paths(&list),
        vec![
            "sub".to_string(),
            "sub/deep".to_string(),
            "sub/deep/gamma.md".to_string(),
            "sub/idea.md".to_string(),
        ]
    );
    let lj = body_json(&list);
    assert_eq!(lj["notes"], lj["entries"]);
    let entries = lj["entries"].as_array().unwrap();
    let sub_dir = &entries[0];
    assert_eq!(sub_dir["name"], "sub");
    assert_eq!(sub_dir["title"], "sub");
    assert_eq!(sub_dir["is_dir"], true);
    assert_eq!(sub_dir["size"], 0);
    assert_eq!(
        sub_dir["mtime"].as_u64().unwrap(),
        sub_dir["modified_ms"].as_u64().unwrap() / 1000
    );
    let idea_entry = entries.iter().find(|e| e["path"] == "sub/idea.md").unwrap();
    assert_eq!(idea_entry["name"], "idea.md");
    assert_eq!(idea_entry["title"], "idea");
    assert_eq!(idea_entry["is_dir"], false);
    assert_eq!(idea_entry["size"], 10);

    // Prefix semantics: dir prefix excludes itself; non-dir prefix matches itself.
    let sub_list = fx.call(&list_req("sub", &eve()));
    assert_eq!(sub_list.status, 200);
    assert_eq!(
        list_paths(&sub_list),
        vec![
            "sub/deep".to_string(),
            "sub/deep/gamma.md".to_string(),
            "sub/idea.md".to_string(),
        ]
    );
    let file_prefix = fx.call(&list_req("sub/deep/gamma.md", &eve()));
    assert_eq!(list_paths(&file_prefix), vec!["sub/deep/gamma.md".to_string()]);

    // mkdir creates ancestors idempotently; rejects note targets/ancestors.
    let mk = fx.call(&req(
        "POST",
        "/mkdir",
        "",
        Some(json!({"path": "notes/archive"})),
        Some(&bob()),
    ));
    assert_eq!(mk.status, 200, "{:?}", body_json(&mk));
    assert_eq!(body_json(&mk), json!({"ok": true, "path": "notes/archive"}));
    let mk_again = fx.call(&req(
        "POST",
        "/mkdir",
        "",
        Some(json!({"path": "notes/archive"})),
        Some(&bob()),
    ));
    assert_eq!(mk_again.status, 200);
    let after_mk = fx.call(&list_req("notes", &bob()));
    assert_eq!(
        list_paths(&after_mk),
        vec!["notes/archive".to_string()]
    );
    let mk_note = fx.call(&req(
        "POST",
        "/mkdir",
        "",
        Some(json!({"path": "sub/idea.md"})),
        Some(&bob()),
    ));
    assert_eq!(mk_note.status, 400);
    let mk_under_note = fx.call(&req(
        "POST",
        "/mkdir",
        "",
        Some(json!({"path": "sub/idea.md/child"})),
        Some(&bob()),
    ));
    assert_eq!(mk_under_note.status, 404);
    assert_eq!(body_json(&mk_under_note)["error"], "parent is not a directory");

    // Writing onto/under a folder or note path.
    let onto_folder = fx.call(&write_req("notes", "x", Some(""), &bob()));
    assert_eq!(onto_folder.status, 400);
    assert_eq!(body_json(&onto_folder)["error"], "is a directory");
    let under_note = fx.call(&write_req("sub/idea.md/child.md", "x", Some(""), &bob()));
    assert_eq!(under_note.status, 404);
    assert_eq!(body_json(&under_note)["error"], "parent is not a directory");
    let read_folder = fx.call(&read_req("notes", &bob()));
    assert_eq!(read_folder.status, 400);
    assert_eq!(body_json(&read_folder)["error"], "not a file");
    let read_folder_md = fx.call(&req(
        "POST",
        "/mkdir",
        "",
        Some(json!({"path": "folder.md"})),
        Some(&bob()),
    ));
    assert_eq!(read_folder_md.status, 200);
    let read_folder_md = fx.call(&read_req("folder.md", &bob()));
    assert_eq!(read_folder_md.status, 400);
    assert_eq!(body_json(&read_folder_md)["error"], "not a file");
    let write_folder_md = fx.call(&write_req("folder.md", "x", Some(""), &bob()));
    assert_eq!(write_folder_md.status, 400);
    assert_eq!(body_json(&write_folder_md)["error"], "is a directory");

    // Rename: preserves folder/content/modified_ms and publishes local event.
    let resp = fx.call(&rename_req("sub/idea.md", "Renamed Note", Some(2222), &bob()));
    assert_eq!(resp.status, 200, "{:?}", body_json(&resp));
    let rj = body_json(&resp);
    assert_eq!(rj["ok"], true);
    assert_eq!(rj["old_path"], "sub/idea.md");
    assert_eq!(rj["path"], "sub/Renamed Note.md");
    assert_eq!(rj["name"], "Renamed Note.md");
    assert_eq!(rj["title"], "Renamed Note");
    assert_eq!(rj["action_ms"], 2222);
    store = serde_json::from_slice(&std::fs::read(fx.local_notes_path()).unwrap()).unwrap();
    assert!(store["notes"].get("sub/idea.md").is_none());
    assert_eq!(
        store["notes"]["sub/Renamed Note.md"]["content"],
        "v2 updated"
    );
    assert_eq!(
        store["notes"]["sub/Renamed Note.md"]["modified_ms"],
        updated_ms
    );

    let msg = renamed_rx.try_recv().expect("notes.renamed local event");
    assert_eq!(msg.topic, "notes.renamed");
    assert_eq!(msg.payload["share_id"], "local");
    assert_eq!(msg.payload["path"], "sub/Renamed Note.md");
    assert_eq!(msg.payload["old_path"], "sub/idea.md");
    assert_eq!(msg.payload["action_ms"], 2222);
    assert_eq!(msg.payload["user"], "bob");

    // Same-path rename is an idempotent 200 no-op (no event, no write).
    let before_bytes = std::fs::read(fx.local_notes_path()).unwrap();
    let noop = fx.call(&rename_req("sub/Renamed Note.md", "Renamed Note", None, &bob()));
    assert_eq!(noop.status, 200);
    assert_eq!(body_json(&noop)["path"], "sub/Renamed Note.md");
    assert!(renamed_rx.try_recv().is_err());
    assert_eq!(std::fs::read(fx.local_notes_path()).unwrap(), before_bytes);

    // Rename collisions (note and folder), folder source, missing source.
    assert_eq!(
        fx.call(&write_req("sub/taken.md", "taken", Some(""), &bob())).status,
        200
    );
    let coll_note = fx.call(&rename_req("sub/Renamed Note.md", "taken", None, &bob()));
    assert_eq!(coll_note.status, 409);
    assert_eq!(body_json(&coll_note), json!({"error": "name taken"}));
    let mk_blocked = fx.call(&req(
        "POST",
        "/mkdir",
        "",
        Some(json!({"path": "sub/Blocked.md"})),
        Some(&bob()),
    ));
    assert_eq!(mk_blocked.status, 200);
    let coll_folder = fx.call(&rename_req("sub/Renamed Note.md", "Blocked", None, &bob()));
    assert_eq!(coll_folder.status, 409);
    assert_eq!(body_json(&coll_folder), json!({"error": "name taken"}));
    assert!(fx.call(&read_req("sub/Renamed Note.md", &bob())).status == 200);
    let dir_src = fx.call(&rename_req("sub/deep", "x", None, &bob()));
    assert_eq!(dir_src.status, 400);
    assert_eq!(body_json(&dir_src)["error"], "is a directory");
    let missing_src = fx.call(&rename_req("sub/nope.md", "x", None, &bob()));
    assert_eq!(missing_src.status, 404);
    assert_eq!(body_json(&missing_src)["error"], "note not found");

    // Delete: missing 404, folder 400, note 200 + local bus event.
    let del_missing = fx.call(&req(
        "DELETE",
        "/delete",
        "path=sub/nope.md",
        None,
        Some(&bob()),
    ));
    assert_eq!(del_missing.status, 404);
    assert_eq!(body_json(&del_missing)["error"], "note not found");
    let del_folder = fx.call(&req(
        "DELETE",
        "/delete",
        "path=notes",
        None,
        Some(&bob()),
    ));
    assert_eq!(del_folder.status, 400);
    assert_eq!(body_json(&del_folder)["error"], "is a directory");
    let del = fx.call(&req(
        "DELETE",
        "/delete",
        "path=sub/taken.md",
        None,
        Some(&bob()),
    ));
    assert_eq!(del.status, 200);
    assert_eq!(body_json(&del), json!({"ok": true, "path": "sub/taken.md"}));
    let msg = deleted_rx.try_recv().expect("notes.deleted local event");
    assert_eq!(msg.payload["share_id"], "local");
    assert_eq!(msg.payload["path"], "sub/taken.md");
    assert_eq!(msg.payload["user"], "bob");
    assert_eq!(fx.call(&read_req("sub/taken.md", &bob())).status, 404);

    // Search: name and content matches, fields + match, sorted by path.
    assert_eq!(
        fx.call(&write_req("other.md", "Hello search body", Some(""), &bob())).status,
        200
    );
    let by_name = fx.call(&search_req("OTHER", &carol()));
    assert_eq!(by_name.status, 200);
    let results = body_json(&by_name)["results"].as_array().unwrap().clone();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["path"], "other.md");
    assert_eq!(results[0]["name"], "other.md");
    assert_eq!(results[0]["title"], "other");
    assert_eq!(results[0]["is_dir"], false);
    assert_eq!(results[0]["size"], 17);
    assert!(results[0]["modified_ms"].as_u64().is_some());
    assert_eq!(results[0]["match"], "name");

    let by_content = fx.call(&search_req("search body", &carol()));
    let results = body_json(&by_content)["results"].as_array().unwrap().clone();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["path"], "other.md");
    assert_eq!(results[0]["match"], "content");
    assert_eq!(fx.call(&search_req("  ", &carol())).status, 400);
    assert_eq!(fx.call(&req("GET", "/search", "", None, Some(&carol()))).status, 400);
}

#[test]
fn local_write_validation_size_cap_and_malformed_bodies() {
    let fx = Fx::new(default_grants(), None, None, Some(10));
    let over = fx.call(&write_req("big.md", "12345678901", Some(""), &bob()));
    assert_eq!(over.status, 413);
    assert_eq!(
        body_json(&over)["error"],
        "note exceeds maximum size of 10 bytes"
    );
    assert!(!fx.local_notes_path().exists());

    let bad_json = fx.call(&HttpRequest {
        method: "POST".into(),
        path: "/api/notes/write".into(),
        query: String::new(),
        headers: HashMap::new(),
        body: b"not-json".to_vec(),
        auth: Some(bob()),
    });
    assert_eq!(bad_json.status, 400);

    for (sub, body) in [
        ("/write", json!({"path": "a.txt", "content": "x"})),
        ("/write", json!({"path": "../a.md", "content": "x"})),
        ("/mkdir", json!({"path": ""})),
        ("/mkdir", json!({"path": "."})),
        ("/mkdir", json!({"path": "../x"})),
        ("/rename", json!({"path": "a.md", "name": "bad/name"})),
        ("/rename", json!({"path": "a.md", "name": ""})),
    ] {
        let resp = fx.call(&req(
            "POST",
            sub,
            "",
            Some(body.clone()),
            Some(&bob()),
        ));
        assert_eq!(resp.status, 400, "{sub} {body}");
    }

    // Creating with a non-empty base_hash is a conflict; empty base_hash is ok.
    let conflict = fx.call(&write_req("new.md", "x", Some(&"a".repeat(64)), &bob()));
    assert_eq!(conflict.status, 409);
    assert_eq!(body_json(&conflict)["current_content"], "");
    assert_eq!(body_json(&conflict)["current_hash"], "");

    let ok = fx.call(&write_req("ok.md", "1234567890", Some(""), &bob()));
    assert_eq!(ok.status, 200, "{:?}", body_json(&ok));
    let h = body_json(&ok)["hash"].as_str().unwrap().to_string();
    let over_update = fx.call(&write_req("ok.md", "12345678901", Some(&h), &bob()));
    assert_eq!(over_update.status, 413);
    assert_eq!(
        body_json(&fx.call(&read_req("ok.md", &bob())))["content"],
        "1234567890"
    );
}

#[test]
fn local_persistence_json_shape_atomicity_and_config_dir_derivation() {
    let tmp = TempDir::new().unwrap();
    let cfg = FrameworkConfig {
        shares: Vec::new(),
        grants: Vec::new(),
        // Invalid/irrelevant folder config must be ignored in local mode.
        apps: notes_apps(Some("/absolute/../ignored"), None, None),
        ..Default::default()
    };

    // Config path parent directory is created/written next to config.toml.
    let cfg_dir = tmp.path().join("server");
    let config_path = cfg_dir.join("config.toml");
    let r1 = start_cfg_at(cfg.clone(), config_path.clone());
    let w = r1
        .app
        .handle_http(&write_req("sub/a.md", "persisted", Some(""), &bob()))
        .unwrap();
    assert_eq!(w.status, 200, "{:?}", body_json(&w));
    let mk = r1
        .app
        .handle_http(&req(
            "POST",
            "/mkdir",
            "",
            Some(json!({"path": "empty-dir"})),
            Some(&bob()),
        ))
        .unwrap();
    assert_eq!(mk.status, 200);

    let notes_path = cfg_dir.join("notes.json");
    assert!(notes_path.is_file());
    let raw = std::fs::read_to_string(&notes_path).unwrap();
    assert!(raw.contains('\n'), "store should be human-readable");
    let parsed: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(parsed["version"], 1);
    assert_eq!(parsed["notes"]["sub/a.md"]["content"], "persisted");
    assert!(parsed["notes"]["sub/a.md"]["modified_ms"].as_u64().is_some());
    assert!(parsed["folders"]["sub"]["modified_ms"].as_u64().is_some());
    assert!(parsed["folders"]["empty-dir"]["modified_ms"].as_u64().is_some());

    // Atomic writes leave no temp files next to the store.
    let names: Vec<String> = std::fs::read_dir(&cfg_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, vec!["notes.json".to_string()]);
    drop(r1);

    // Restart with a fresh NotesApp and same config path: notes persist.
    let r2 = start_cfg_at(cfg.clone(), config_path.clone());
    let list = r2
        .app
        .handle_http(&list_req("", &carol()))
        .unwrap();
    assert_eq!(list.status, 200);
    assert_eq!(
        list_paths(&list),
        vec![
            "empty-dir".to_string(),
            "sub".to_string(),
            "sub/a.md".to_string(),
        ]
    );
    let read = r2
        .app
        .handle_http(&read_req("sub/a.md", &bob()))
        .unwrap();
    assert_eq!(read.status, 200);
    assert_eq!(body_json(&read)["content"], "persisted");
    let ren = r2
        .app
        .handle_http(&rename_req("sub/a.md", "b", None, &carol()))
        .unwrap();
    assert_eq!(ren.status, 200);
    let del = r2
        .app
        .handle_http(&req(
            "DELETE",
            "/delete",
            "path=sub/b.md",
            None,
            Some(&bob()),
        ))
        .unwrap();
    assert_eq!(del.status, 200);
    drop(r2);

    // config_path that is an existing directory uses that directory itself.
    let existing_dir = tmp.path().join("existing");
    std::fs::create_dir_all(&existing_dir).unwrap();
    let r3 = start_cfg_at(cfg, existing_dir.clone());
    let w = r3
        .app
        .handle_http(&write_req("x.md", "x", Some(""), &bob()))
        .unwrap();
    assert_eq!(w.status, 200);
    assert!(existing_dir.join("notes.json").is_file());
}

#[test]
fn local_corrupt_or_invalid_store_returns_500_without_overwrite() {
    let fx = Fx::new(default_grants(), None, None, None);
    let corrupt = b"{ definitely not json".to_vec();
    std::fs::write(fx.local_notes_path(), &corrupt).unwrap();

    for resp in [
        fx.call(&list_req("", &bob())),
        fx.call(&read_req("a.md", &bob())),
        fx.call(&write_req("a.md", "x", Some(""), &bob())),
        fx.call(&req(
            "DELETE",
            "/delete",
            "path=a.md",
            None,
            Some(&bob()),
        )),
        fx.call(&rename_req("a.md", "b", None, &bob())),
        fx.call(&search_req("x", &bob())),
        fx.call(&req(
            "POST",
            "/mkdir",
            "",
            Some(json!({"path": "dir"})),
            Some(&bob()),
        )),
    ] {
        assert_eq!(resp.status, 500);
        assert!(body_json(&resp)["error"].as_str().is_some());
        assert_eq!(std::fs::read(fx.local_notes_path()).unwrap(), corrupt);
    }

    // Invalid stored note/folder keys are also rejected with 500.
    for bad_store in [
        json!({
            "version": 1,
            "notes": { "../evil.md": { "content": "x", "modified_ms": 1 } },
            "folders": {}
        }),
        json!({
            "version": 1,
            "notes": {},
            "folders": { ".bh_filesync": { "modified_ms": 1 } }
        }),
        json!({
            "version": 1,
            "notes": {},
            "folders": { "sub/": { "modified_ms": 1 } }
        }),
    ] {
        let bytes = serde_json::to_vec(&bad_store).unwrap();
        std::fs::write(fx.local_notes_path(), &bytes).unwrap();
        let resp = fx.call(&list_req("", &bob()));
        assert_eq!(resp.status, 500, "{bad_store}");
        assert_eq!(std::fs::read(fx.local_notes_path()).unwrap(), bytes);
    }
}

#[test]
fn local_search_caps_at_100_and_sorts_by_path() {
    let fx = Fx::new(default_grants(), None, None, None);
    let mut notes = serde_json::Map::new();
    for i in 0..105 {
        notes.insert(
            format!("bulk-{i:03}.md"),
            json!({ "content": format!("bulk match {i}"), "modified_ms": 1000 + i }),
        );
    }
    let store = json!({
        "version": 1,
        "notes": notes,
        "folders": {},
    });
    std::fs::write(
        fx.local_notes_path(),
        serde_json::to_vec_pretty(&store).unwrap(),
    )
    .unwrap();

    let resp = fx.call(&search_req("bulk", &bob()));
    assert_eq!(resp.status, 200, "{:?}", body_json(&resp));
    let j = body_json(&resp);
    assert_eq!(j["truncated"], true);
    let results = j["results"].as_array().unwrap();
    assert_eq!(results.len(), 100);
    assert_eq!(results[0]["path"], "bulk-000.md");
    assert_eq!(results[0]["match"], "name");
    assert_eq!(results[99]["path"], "bulk-099.md");
    assert_eq!(results[0]["title"], "bulk-000");
}

#[test]
fn configured_share_id_and_first_accessible_share() {
    let tmp = TempDir::new().unwrap();
    let root1 = tmp.path().join("one");
    let root2 = tmp.path().join("two");
    std::fs::create_dir_all(&root1).unwrap();
    std::fs::create_dir_all(&root2).unwrap();
    let shares = vec![
        share_def("s1", "One", &root1, "owner"),
        share_def("s2", "Two", &root2, "owner"),
    ];
    let grants = vec![
        grant("s1", "user", "owner", "editor", ""),
        grant("s2", "user", "eve", "editor", ""),
    ];

    // Explicit share_id by name -> writes go to share 2.
    let cfg = FrameworkConfig {
        shares: shares.clone(),
        grants: grants.clone(),
        apps: notes_apps(None, Some("Two"), None),
        ..Default::default()
    };
    let r = start_cfg(cfg);
    let resp = r
        .app
        .handle_http(&write_req("named.md", "two", Some(""), &eve()))
        .unwrap();
    assert_eq!(resp.status, 200, "{:?}", body_json(&resp));
    assert!(root2.join("Notes/named.md").exists());
    assert!(!root1.join("Notes/named.md").exists());

    // Explicit share id string works too.
    let cfg2 = FrameworkConfig {
        shares: shares.clone(),
        grants: grants.clone(),
        apps: notes_apps(None, Some("s1"), None),
        ..Default::default()
    };
    let r2 = start_cfg(cfg2);
    let resp = r2
        .app
        .handle_http(&write_req("byid.md", "one", Some(""), &owner()))
        .unwrap();
    assert_eq!(resp.status, 200);
    assert!(root1.join("Notes/byid.md").exists());

    // Empty share_id -> local JSON fallback next to config.toml, NOT the first
    // share accessible to the caller.
    let cfg3 = FrameworkConfig {
        shares,
        grants,
        apps: notes_apps(None, Some(""), None),
        ..Default::default()
    };
    let local_cfg_dir = tmp.path().join("cfg-empty-share");
    let r3 = start_cfg_at(cfg3, local_cfg_dir.join("config.toml"));
    let resp = r3
        .app
        .handle_http(&write_req("auto.md", "auto", Some(""), &eve()))
        .unwrap();
    assert_eq!(resp.status, 200, "{:?}", body_json(&resp));
    assert!(local_cfg_dir.join("notes.json").is_file());
    assert!(!root2.join("Notes/auto.md").exists());
    assert!(!root1.join("Notes/auto.md").exists());

    // Unknown configured share -> 404 at request time (start does not panic).
    let cfg4 = FrameworkConfig {
        shares: vec![share_def("s1", "One", &root1, "owner")],
        apps: notes_apps(None, Some("missing"), None),
        ..Default::default()
    };
    let r4 = start_cfg(cfg4);
    let resp = r4
        .app
        .handle_http(&list_req("", &owner()))
        .unwrap();
    assert_eq!(resp.status, 404);

    // No shares configured -> local JSON mode works; UI still served.
    let noshares_dir = tmp.path().join("cfg-no-shares");
    let r5 = start_cfg_at(
        FrameworkConfig {
            apps: notes_apps(None, None, None),
            ..Default::default()
        },
        noshares_dir.join("config.toml"),
    );
    let resp = r5
        .app
        .handle_http(&list_req("", &owner()))
        .unwrap();
    assert_eq!(resp.status, 200);
    let w = r5
        .app
        .handle_http(&write_req("solo.md", "alone", Some(""), &owner()))
        .unwrap();
    assert_eq!(w.status, 200, "{:?}", body_json(&w));
    assert!(noshares_dir.join("notes.json").is_file());
    let ui = r5
        .app
        .handle_http(&HttpRequest {
            method: "GET".into(),
            path: "/apps/notes".into(),
            query: String::new(),
            headers: HashMap::new(),
            body: Vec::new(),
            auth: None,
        })
        .unwrap();
    assert_eq!(ui.status, 200);
}

#[test]
fn custom_folder_config_and_default_note_creation() {
    let fx = Fx::new(default_grants(), Some("Journal"), Some("s1"), None);
    let resp = fx.call(&write_req("entry.md", "journal", Some(""), &eve()));
    assert_eq!(resp.status, 200);
    assert_eq!(
        std::fs::read(fx.root.join("Journal/entry.md")).unwrap(),
        b"journal"
    );
    assert!(!fx.root.join("Notes/entry.md").exists());

    // mkdir by editor creates folder under the notes folder; viewer denied.
    let mk = fx.call(&req(
        "POST",
        "/mkdir",
        "",
        Some(json!({"path": "ideas"})),
        Some(&eve()),
    ));
    assert_eq!(mk.status, 200);
    assert!(fx.root.join("Journal/ideas").is_dir());
    let mk_viewer = fx.call(&req(
        "POST",
        "/mkdir",
        "",
        Some(json!({"path": "viewer-dir"})),
        Some(&bob()),
    ));
    assert_eq!(mk_viewer.status, 403);
    assert!(!fx.root.join("Journal/viewer-dir").exists());
}

#[test]
fn registry_registration_starts_and_serves_ui_and_api() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("share");
    std::fs::create_dir_all(&root).unwrap();
    let mut cfg = FrameworkConfig::default();
    cfg.shares = vec![share_def("s1", "Docs", &root, "owner")];
    cfg.apps = notes_apps(None, Some("s1"), None);
    let cfg = Arc::new(cfg);
    let shares = ShareStore::from_config(&cfg, None);
    let registry = AppRegistry::new(
        MessageBus::new(),
        Arc::clone(&cfg),
        UserStore::empty(),
        tmp.path().join("config.toml"),
        shares,
    );
    registry.register(NotesApp::new()).unwrap();
    let info = registry.app_info("notes").expect("registered");
    assert_eq!(info.status, AppStatus::Running);
    assert_eq!(info.http_prefix, Some("/api/notes"));
    assert_eq!(info.ui_prefix, Some("/apps/notes"));
    assert_eq!(info.nav_label, "Notes");
    assert!(info.show_in_nav);
    assert_eq!(
        info.publishes,
        vec![
            "notes.created",
            "notes.updated",
            "notes.deleted",
            "notes.renamed"
        ]
    );

    let ui = registry.route_http(&HttpRequest {
        method: "GET".into(),
        path: "/apps/notes".into(),
        query: String::new(),
        headers: HashMap::new(),
        body: Vec::new(),
        auth: None,
    });
    assert_eq!(ui.status, 200);
    assert_eq!(ui.body, NOTES_HTML.as_bytes());

    let mut headers = HashMap::new();
    headers.insert("x-bytehive-user".into(), "owner".into());
    headers.insert("x-bytehive-role".into(), "user".into());
    let list = registry.route_http(&HttpRequest {
        method: "GET".into(),
        path: "/api/notes/list".into(),
        query: String::new(),
        headers,
        body: Vec::new(),
        auth: None,
    });
    assert_eq!(list.status, 200);
    registry.stop_all();
}

#[test]
fn note_hash_is_lowercase_64_char_hex_and_matches_blake3() {
    let fx = Fx::new(default_grants(), None, Some("s1"), None);
    let content = "unicode ✓ and \\ backslash\n";
    let resp = fx.call(&write_req("u.md", content, Some(""), &eve()));
    assert_eq!(resp.status, 200);
    let hash = body_json(&resp)["hash"].as_str().unwrap().to_string();
    assert_eq!(hash.len(), 64);
    assert!(hash.chars().all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)));
    assert_eq!(hash, blake3::hash(content.as_bytes()).to_hex().to_string());
    let read = fx.call(&read_req("u.md", &eve()));
    assert_eq!(body_json(&read)["hash"], hash);
}
