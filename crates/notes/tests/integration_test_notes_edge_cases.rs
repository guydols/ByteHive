//! Integration tests for notes handlers and fs_util edge cases.

use bytehive_core::app::{App, AppContext};
use bytehive_core::config::{FrameworkConfig, GrantDef, ShareDef};
use bytehive_core::safefs::{EntryKind, RelPath, SafeRoot};
use bytehive_core::shares::ShareStore;
use bytehive_core::users::{AuthContext, AuthMethod, UserStore};
use bytehive_core::{AppRegistry, HttpRequest, HttpResponse, MessageBus};
use bytehive_notes::fs_util::{
    full_base_rel, full_rel, join_rel, now_ms, parse_dir_rel, safe_kind, walk_notes,
};
use bytehive_notes::handlers::{percent_decode, query_param};
use bytehive_notes::NotesApp;
use crossbeam_channel::bounded;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tempfile::TempDir;

struct Running {
    app: Arc<NotesApp>,
    #[allow(dead_code)]
    bus: Arc<MessageBus>,
    _shutdown: crossbeam_channel::Sender<()>,
}

fn start_cfg(cfg: FrameworkConfig) -> Running {
    start_cfg_at(cfg, PathBuf::from("config.toml"))
}

fn start_cfg_at(cfg: FrameworkConfig, config_path: PathBuf) -> Running {
    let app = NotesApp::new();
    let bus = MessageBus::new();
    let shares = ShareStore::from_config(&cfg, None);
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
fn eve() -> AuthContext {
    user_ctx("eve", &["user"])
}
fn carol() -> AuthContext {
    user_ctx("carol", &["user"])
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
    fn new(
        grants: Vec<GrantDef>,
        folder: Option<&str>,
        share_id: Option<&str>,
        max: Option<u64>,
    ) -> Self {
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

fn req_raw(
    method: &str,
    sub: &str,
    query: &str,
    body: &[u8],
    auth: Option<&AuthContext>,
) -> HttpRequest {
    HttpRequest {
        method: method.into(),
        path: format!("/api/notes{sub}"),
        query: query.into(),
        headers: HashMap::new(),
        body: body.to_vec(),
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

fn delete_req(path: &str, auth: &AuthContext) -> HttpRequest {
    req(
        "DELETE",
        "/delete",
        &format!("path={}", encode(path)),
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

fn rp(s: &str) -> RelPath {
    RelPath::parse(s).unwrap()
}

fn running_as_root() -> bool {
    use std::os::unix::fs::MetadataExt;
    // A freshly created temp file is owned by the process's effective uid;
    // root bypasses mode-based permission checks.
    let probe_dir = tempfile::tempdir().unwrap();
    let probe = probe_dir.path().join("uid-probe");
    std::fs::write(&probe, b"").unwrap();
    std::fs::metadata(&probe).unwrap().uid() == 0
}

// ─── fs_util pure helpers ────────────────────────────────────────────────────

#[test]
fn fs_util_path_helpers_cover_all_branches() {
    // parse_dir_rel control character rejection.
    for bad in ["a\0b", "a\nb", "a\tb", "a\rb"] {
        assert!(parse_dir_rel(bad).is_err(), "expected reject for {bad:?}");
    }
    assert!(parse_dir_rel("").unwrap().is_none());
    assert_eq!(parse_dir_rel("a/./b//").unwrap().unwrap().to_string_lossy(), "a/b");

    let note = rp("note.md");
    let folder = rp("Notes");
    assert_eq!(full_rel(Some(&folder), &note).to_string_lossy(), "Notes/note.md");
    assert_eq!(full_rel(None, &note).to_string_lossy(), "note.md");

    let sub = rp("sub");
    assert_eq!(
        full_base_rel(Some(&folder), Some(&sub)).unwrap().to_string_lossy(),
        "Notes/sub"
    );
    assert_eq!(
        full_base_rel(Some(&folder), None).unwrap().to_string_lossy(),
        "Notes"
    );
    assert_eq!(
        full_base_rel(None, Some(&sub)).unwrap().to_string_lossy(),
        "sub"
    );
    assert!(full_base_rel(None, None).is_none());

    assert_eq!(join_rel(None, "a.md").unwrap().to_string_lossy(), "a.md");
    assert_eq!(
        join_rel(Some(&folder), "b.md").unwrap().to_string_lossy(),
        "Notes/b.md"
    );
    for bad in ["", ".", "..", "a/b", "a\0b"] {
        assert!(join_rel(None, bad).is_err(), "join_rel should reject {bad:?}");
    }

    let before = now_ms();
    assert!(before > 0);
    assert!(now_ms() >= before);
}

#[test]
fn fs_util_safe_kind_and_walk_edges() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    std::fs::write(root.join("real.md"), b"hi").unwrap();
    std::fs::create_dir(root.join("dir")).unwrap();
    std::fs::create_dir_all(root.join("Walk")).unwrap();
    symlink(root.join("real.md"), root.join("link.md")).unwrap();

    let safe = SafeRoot::open(root).unwrap();
    assert_eq!(safe_kind(&safe, &rp("missing.md")).unwrap(), None);
    assert_eq!(safe_kind(&safe, &rp("real.md")).unwrap(), Some(EntryKind::File));
    assert_eq!(safe_kind(&safe, &rp("dir")).unwrap(), Some(EntryKind::Dir));
    assert_eq!(safe_kind(&safe, &rp("link.md")).unwrap(), Some(EntryKind::Symlink));
    // Missing parent / parent is a regular file -> Ok(None).
    assert_eq!(safe_kind(&safe, &rp("real.md/child.md")).unwrap(), None);

    // Unreadable parent surfaces as Err when permissions are enforced.
    let locked = root.join("locked");
    std::fs::create_dir(&locked).unwrap();
    if running_as_root() {
        eprintln!("skipping unreadable-parent assertion: running as root bypasses chmod");
    } else {
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let read_denied = std::fs::read_dir(&locked).is_err();
        let res = safe_kind(&safe, &rp("locked/child.md"));
        // Restore permissions before asserting so TempDir cleanup works.
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        if read_denied {
            assert!(res.is_err());
        }
    }

    // walk_notes: symlinked folder and regular-file folder errors.
    symlink(root.join("dir"), root.join("SymFolder")).unwrap();
    std::fs::write(root.join("FileFolder"), b"x").unwrap();
    let err = walk_notes(&safe, Some(&rp("SymFolder"))).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    let err = walk_notes(&safe, Some(&rp("FileFolder"))).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    assert!(walk_notes(&safe, Some(&rp("NoSuchFolder"))).unwrap().is_empty());

    // walk_dir skips non-UTF-8 names and unusual entry kinds (socket = Other).
    let walk = root.join("Walk");
    let bad_name = std::ffi::OsString::from_vec(b"bad\xff.md".to_vec());
    std::fs::write(walk.join(bad_name), b"ignored").unwrap();
    let _sock = UnixListener::bind(walk.join("sock")).unwrap();
    std::fs::write(walk.join("ok.md"), b"ok").unwrap();
    let entries = walk_notes(&safe, Some(&rp("Walk"))).unwrap();
    let rels: Vec<String> = entries.iter().map(|e| e.rel.to_string_lossy()).collect();
    assert_eq!(rels, vec!["ok.md".to_string()]);

    // Depth cap: entries deeper than MAX_WALK_DEPTH are not walked.
    let deep = root.join("Deep");
    std::fs::create_dir(&deep).unwrap();
    let mut cur = deep.clone();
    for i in 0..67 {
        cur = cur.join(format!("d{i}"));
        std::fs::create_dir(&cur).unwrap();
    }
    std::fs::write(cur.join("bottom.md"), b"bottom").unwrap();
    let entries = walk_notes(&safe, Some(&rp("Deep"))).unwrap();
    assert!(entries.iter().any(|e| e.rel.to_string_lossy() == "d0"));
    assert!(
        entries
            .iter()
            .all(|e| !e.rel.to_string_lossy().ends_with("bottom.md")),
        "depth cap should stop before the bottom note"
    );
}

// ─── percent_decode / query_param ────────────────────────────────────────────

#[test]
fn percent_decode_and_query_param_edge_cases() {
    assert_eq!(percent_decode("a%20b+c"), "a b c");
    assert_eq!(percent_decode("%41%42"), "AB");
    assert_eq!(percent_decode("100%25"), "100%");
    assert_eq!(percent_decode("%"), "%");
    assert_eq!(percent_decode("%2"), "%2");
    assert_eq!(percent_decode("%ZZ"), "%ZZ");
    assert_eq!(percent_decode("%2G"), "%2G");
    assert_eq!(percent_decode("%2g"), "%2g");
    assert_eq!(percent_decode("abc%"), "abc%");
    // Invalid UTF-8 bytes are replaced lossily rather than panicking.
    assert_eq!(percent_decode("%FF"), "\u{FFFD}");
    // Raw `+` maps to space, while an encoded `%2B` stays a literal plus.
    assert_eq!(percent_decode("a+b%2Bc"), "a b+c");

    assert_eq!(query_param("a=1&b=two+words", "a").as_deref(), Some("1"));
    assert_eq!(query_param("a=1&b=two+words", "b").as_deref(), Some("two words"));
    assert_eq!(query_param("empty=&flag&y=2", "empty").as_deref(), Some(""));
    assert_eq!(query_param("empty=&flag&y=2", "flag").as_deref(), Some(""));
    assert_eq!(query_param("empty=&flag&y=2", "missing"), None);
    assert_eq!(query_param("a=first&a=second", "a").as_deref(), Some("first"));
    assert_eq!(query_param("", "anything"), None);
}

// ─── list branches ───────────────────────────────────────────────────────────

#[test]
fn list_prefix_filters_symlink_prefix_and_outside_grants() {
    let fx = Fx::new(default_grants(), None, Some("s1"), None);
    assert_eq!(fx.call(&write_req("alpha.md", "a", Some(""), &eve())).status, 200);
    assert_eq!(
        fx.call(&write_req("sub/beta.md", "b", Some(""), &eve())).status,
        200
    );

    // A prefix pointing at a file (not a directory) is filtered over the tree.
    let partial = fx.call(&list_req("alpha.md", &eve()));
    assert_eq!(partial.status, 200);
    assert_eq!(list_paths(&partial), vec!["alpha.md".to_string()]);

    // Prefix pointing at a symlinked directory -> 404 (never followed).
    let outside = TempDir::new().unwrap();
    std::fs::write(outside.path().join("secret.md"), b"secret").unwrap();
    symlink(outside.path(), fx.notes_root().join("linkdir")).unwrap();
    assert_eq!(fx.call(&list_req("linkdir", &eve())).status, 404);

    // Caller with grants only outside the notes folder gets 403; a role=none
    // grant under the folder is skipped.
    let grants = vec![
        grant("s1", "user", "dave", "viewer", "Other"),
        grant("s1", "user", "dave", "none", "Notes/sub"),
        grant("s1", "user", "carol", "viewer", "Notes/sub"),
    ];
    let fx2 = Fx::new(grants, None, Some("s1"), None);
    assert_eq!(
        fx2.call(&write_req("sub/beta.md", "b", Some(""), &owner())).status,
        200
    );
    let dave = user_ctx("dave", &["user"]);
    assert_eq!(fx2.call(&list_req("", &dave)).status, 403);
    assert_eq!(fx2.call(&list_req("", &carol())).status, 200);
}

#[test]
fn list_and_search_walk_errors_when_notes_folder_is_symlink_or_file() {
    // Notes folder is a symlink -> walk_notes returns NotFound -> 404.
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("share");
    std::fs::create_dir_all(&root).unwrap();
    let outside = TempDir::new().unwrap();
    std::fs::write(outside.path().join("secret.md"), b"secret").unwrap();
    symlink(outside.path(), root.join("Notes")).unwrap();
    let cfg = FrameworkConfig {
        shares: vec![share_def("s1", "Docs", &root, "owner")],
        apps: notes_apps(None, Some("s1"), None),
        ..Default::default()
    };
    let r = start_cfg(cfg);
    assert_eq!(
        r.app
            .handle_http(&list_req("", &owner()))
            .unwrap()
            .status,
        404
    );
    assert_eq!(
        r.app
            .handle_http(&search_req("secret", &owner()))
            .unwrap()
            .status,
        404
    );

    // Notes folder is a regular file -> walk_notes returns InvalidInput -> 400.
    let tmp2 = TempDir::new().unwrap();
    let root2 = tmp2.path().join("share");
    std::fs::create_dir_all(&root2).unwrap();
    std::fs::write(root2.join("Notes"), b"not a directory").unwrap();
    let cfg2 = FrameworkConfig {
        shares: vec![share_def("s1", "Docs", &root2, "owner")],
        apps: notes_apps(None, Some("s1"), None),
        ..Default::default()
    };
    let r2 = start_cfg(cfg2);
    assert_eq!(
        r2.app.handle_http(&list_req("", &owner())).unwrap().status,
        400
    );
    assert_eq!(
        r2.app
            .handle_http(&search_req("x", &owner()))
            .unwrap()
            .status,
        400
    );
    // Writing under a file-as-parent returns 404 (parent is not a directory).
    let w = r2
        .app
        .handle_http(&write_req("new.md", "x", Some(""), &owner()))
        .unwrap();
    assert_eq!(w.status, 404);
}

#[test]
fn empty_folder_config_uses_share_root_and_top_level_writes() {
    let fx = Fx::new(default_grants(), Some(""), Some("s1"), None);
    let w = fx.call(&write_req("top.md", "root note", Some(""), &eve()));
    assert_eq!(w.status, 200, "{:?}", body_json(&w));
    assert!(fx.root.join("top.md").is_file());
    let list = fx.call(&list_req("", &owner()));
    assert_eq!(list.status, 200);
    assert_eq!(list_paths(&list), vec!["top.md".to_string()]);
    let read = fx.call(&read_req("top.md", &owner()));
    assert_eq!(read.status, 200);
    assert_eq!(body_json(&read)["content"], "root note");
}

// ─── read/write/delete/mkdir/search error branches ───────────────────────────

#[test]
fn read_write_delete_reject_special_file_kinds_and_bad_requests() {
    let fx = Fx::new(default_grants(), None, Some("s1"), None);
    std::fs::create_dir_all(fx.notes_root()).unwrap();
    std::fs::create_dir_all(fx.notes_root().join("dir.md")).unwrap();
    let _sock = UnixListener::bind(fx.notes_root().join("sock.md")).unwrap();
    let outside = TempDir::new().unwrap();
    std::fs::write(outside.path().join("target.md"), b"outside").unwrap();
    symlink(outside.path().join("target.md"), fx.notes_root().join("slink.md")).unwrap();

    // Invalid JSON write body -> 400.
    let bad_json = fx.call(&req_raw("POST", "/write", "", b"not-json", Some(&eve())));
    assert_eq!(bad_json.status, 400);

    // Directory named *.md -> read/write/delete all reject (400).
    assert_eq!(fx.call(&read_req("dir.md", &eve())).status, 400);
    assert_eq!(
        fx.call(&write_req("dir.md", "x", Some(""), &eve())).status,
        400
    );
    assert_eq!(fx.call(&delete_req("dir.md", &eve())).status, 400);

    // Other file kinds (socket) -> 404.
    assert_eq!(fx.call(&read_req("sock.md", &eve())).status, 404);
    assert_eq!(
        fx.call(&write_req("sock.md", "x", Some(""), &eve())).status,
        404
    );
    assert_eq!(fx.call(&delete_req("sock.md", &eve())).status, 404);

    // Symlink delete -> 404 and target untouched.
    assert_eq!(fx.call(&delete_req("slink.md", &eve())).status, 404);
    assert_eq!(
        std::fs::read(outside.path().join("target.md")).unwrap(),
        b"outside"
    );

    // Parent exists but is a regular file -> 404 "parent is not a directory".
    std::fs::write(fx.notes_root().join("plain"), b"file").unwrap();
    let bad_parent = fx.call(&write_req("plain/child.md", "x", Some(""), &eve()));
    assert_eq!(bad_parent.status, 404);

    // Grandparent is a file: create_dir_all failure maps to an error status.
    std::fs::write(fx.notes_root().join("blocker"), b"file").unwrap();
    let blocked = fx.call(&write_req("blocker/inner/child.md", "x", Some(""), &eve()));
    assert!(blocked.status >= 400, "status {}", blocked.status);

    // Delete without path query -> 400.
    let no_path = fx.call(&req("DELETE", "/delete", "", None, Some(&eve())));
    assert_eq!(no_path.status, 400);

    // Search whitespace-only query -> 400.
    let blank = fx.call(&search_req("   ", &eve()));
    assert_eq!(blank.status, 400);
}

#[test]
fn write_mkdir_parent_permission_edges() {
    // Target role allows write, but parent has no write grant -> 403.
    let grants = vec![
        grant("s1", "user", "eve", "editor", "Notes/sub/new.md"),
        grant("s1", "user", "eve", "editor", "Notes/sub/newdir"),
    ];
    let fx = Fx::new(grants, None, Some("s1"), None);
    let w = fx.call(&write_req("sub/new.md", "x", Some(""), &eve()));
    assert_eq!(w.status, 403);
    assert!(!fx.notes_root().join("sub/new.md").exists());

    let mk = fx.call(&req(
        "POST",
        "/mkdir",
        "",
        Some(json!({"path": "sub/newdir"})),
        Some(&eve()),
    ));
    assert_eq!(mk.status, 403);
    assert!(!fx.notes_root().join("sub/newdir").exists());
}

#[test]
fn mkdir_bad_bodies_and_existing_file_failure() {
    let fx = Fx::new(default_grants(), None, Some("s1"), None);
    // Invalid JSON -> 400.
    assert_eq!(
        fx.call(&req_raw("POST", "/mkdir", "", b"{oops", Some(&eve())))
            .status,
        400
    );
    // Empty / dot path -> 400 "path required".
    for path in ["", ".", "  "] {
        let r = fx.call(&req(
            "POST",
            "/mkdir",
            "",
            Some(json!({"path": path})),
            Some(&eve()),
        ));
        assert_eq!(r.status, 400, "path {path:?}");
    }

    // Target path already exists as a regular file -> create_dir_all fails.
    assert_eq!(
        fx.call(&write_req("existing.md", "x", Some(""), &eve())).status,
        200
    );
    let mk = fx.call(&req(
        "POST",
        "/mkdir",
        "",
        Some(json!({"path": "existing.md"})),
        Some(&eve()),
    ));
    assert!(mk.status >= 400, "mkdir over file status {}", mk.status);
    assert!(fx.notes_root().join("existing.md").is_file());

    // Valid nested mkdir still succeeds.
    let ok = fx.call(&req(
        "POST",
        "/mkdir",
        "",
        Some(json!({"path": "a/b/c"})),
        Some(&eve()),
    ));
    assert_eq!(ok.status, 200);
    assert!(fx.notes_root().join("a/b/c").is_dir());
}

#[test]
fn request_context_failures_for_all_mutating_and_search_handlers() {
    let fx = Fx::new(default_grants(), None, Some("missing"), None);
    assert_eq!(
        fx.call(&write_req("a.md", "x", Some(""), &eve())).status,
        404
    );
    assert_eq!(fx.call(&delete_req("a.md", &eve())).status, 404);
    assert_eq!(
        fx.call(&req(
            "POST",
            "/mkdir",
            "",
            Some(json!({"path": "dir"})),
            Some(&eve())
        ))
        .status,
        404
    );
    assert_eq!(fx.call(&search_req("hello", &eve())).status, 404);
    assert_eq!(fx.call(&list_req("", &eve())).status, 404);
    assert_eq!(fx.call(&read_req("a.md", &eve())).status, 404);
}

#[test]
fn registry_route_sanity_unchanged() {
    // Sanity check that the app still registers through the registry as before.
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
