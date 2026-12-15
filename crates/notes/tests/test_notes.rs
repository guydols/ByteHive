#![cfg(test)]

use bytehive_core::app::{App, AppContext};
use bytehive_core::config::{FrameworkConfig, GrantDef, ShareDef};
use bytehive_core::html::NOTES_HTML;
use bytehive_core::shares::ShareStore;
use bytehive_core::users::{AuthContext, AuthMethod, UserStore};
use bytehive_core::{AppRegistry, AppStatus, HttpRequest, HttpResponse, MessageBus};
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
    let app = NotesApp::new();
    let bus = MessageBus::new();
    let shares = ShareStore::from_config(&cfg, None);
    let (tx, rx) = bounded(1);
    let ctx = AppContext {
        bus: Arc::clone(&bus),
        config: cfg.app_config("notes"),
        shutdown: rx,
        auth_service: UserStore::empty(),
        config_path: PathBuf::from("config.toml"),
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
    running: Running,
}

impl Fx {
    fn new(grants: Vec<GrantDef>, folder: Option<&str>, share_id: Option<&str>, max: Option<u64>) -> Self {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("share");
        std::fs::create_dir_all(&root).unwrap();
        let cfg = FrameworkConfig {
            shares: vec![share_def("s1", "Docs", &root, "owner")],
            grants,
            apps: notes_apps(folder, share_id, max),
            ..Default::default()
        };
        let running = start_cfg(cfg);
        Self {
            _tmp: tmp,
            root,
            running,
        }
    }

    fn app(&self) -> &Arc<NotesApp> {
        &self.running.app
    }

    fn notes_root(&self) -> PathBuf {
        self.root.join("Notes")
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
    for topic in ["notes.created", "notes.updated", "notes.deleted"] {
        assert!(m.publishes.contains(&topic), "missing publish {topic}");
    }
    let cfg = NotesConfig::default();
    assert_eq!(cfg.folder, "Notes");
    assert_eq!(cfg.max_bytes(), 1_000_000);
}

#[test]
fn ui_route_serves_embedded_html_without_auth() {
    let fx = Fx::new(default_grants(), None, None, None);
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
    let fx = Fx::new(default_grants(), None, None, None);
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
    let fx = Fx::new(default_grants(), None, None, None);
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
    let fx = Fx::new(default_grants(), None, None, None);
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
    let fx = Fx::new(default_grants(), None, None, Some(10));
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
    let fx = Fx::new(default_grants(), None, None, None);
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
    let fx = Fx::new(default_grants(), None, None, None);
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
    let fx = Fx::new(default_grants(), None, None, None);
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
    let fx = Fx::new(default_grants(), None, None, None);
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
    let fx = Fx::new(default_grants(), None, None, None);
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
        apps: notes_apps(None, None, None),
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
    let fx = Fx::new(default_grants(), None, None, None);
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
    let fx = Fx::new(default_grants(), None, None, None);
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
    let fx = Fx::new(default_grants(), None, None, None);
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
    let fx = Fx::new(default_grants(), None, None, None);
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
    assert_eq!(msg.payload["path"], "gone.md");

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

    // Empty share_id -> first share accessible to caller (eve only has s2).
    let cfg3 = FrameworkConfig {
        shares,
        grants,
        apps: notes_apps(None, Some(""), None),
        ..Default::default()
    };
    let r3 = start_cfg(cfg3);
    let resp = r3
        .app
        .handle_http(&write_req("auto.md", "auto", Some(""), &eve()))
        .unwrap();
    assert_eq!(resp.status, 200, "{:?}", body_json(&resp));
    assert!(root2.join("Notes/auto.md").exists());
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

    // No shares configured -> starts Ok, API fails cleanly, UI still served.
    let r5 = start_cfg(FrameworkConfig {
        apps: notes_apps(None, None, None),
        ..Default::default()
    });
    let resp = r5
        .app
        .handle_http(&list_req("", &owner()))
        .unwrap();
    assert!(resp.status >= 400);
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
    let fx = Fx::new(default_grants(), Some("Journal"), None, None);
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
    cfg.apps = notes_apps(None, None, None);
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
    assert_eq!(info.publishes, vec!["notes.created", "notes.updated", "notes.deleted"]);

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
    let fx = Fx::new(default_grants(), None, None, None);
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
