#![cfg(test)]

use bytehive_core::safefs::{read_marker, write_marker, MarkerState, ShareMarker};
use bytehive_core::users::{AuthContext, AuthMethod};
use bytehive_core::{
    App, FrameworkConfig, GrantDef, HttpRequest, HttpResponse, ShareDef, SpacesConfig,
};
use bytehive_filebrowser::fs_util::{cached_dir_size, DIR_SIZE_CACHE_TTL, DIR_SIZE_MAX_ENTRIES};
use bytehive_filebrowser::{FileBrowserApp, Inner, PublicLink};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;
use tempfile::TempDir;

fn user_ctx(username: &str, groups: &[&str]) -> AuthContext {
    AuthContext {
        username: username.into(),
        display_name: username.into(),
        groups: groups.iter().map(|g| g.to_string()).collect(),
        method: AuthMethod::Session,
    }
}

fn admin() -> AuthContext {
    user_ctx("admin", &["admin", "user"])
}

fn alice() -> AuthContext {
    user_ctx("alice", &["user"])
}

fn make_app(root: &Path, cfg: FrameworkConfig) -> Arc<FileBrowserApp> {
    make_app_with_expiry(root, cfg, None)
}

fn make_app_with_expiry(
    root: &Path,
    cfg: FrameworkConfig,
    expiry_days: Option<u64>,
) -> Arc<FileBrowserApp> {
    let app = FileBrowserApp::new(&cfg);
    *app.inner.write() = Some(Inner {
        root: root.to_path_buf(),
        max_upload_bytes: 10 * 1024 * 1024,
        allow_delete: true,
        trash_manager: bytehive_core::TrashManager::new(root.to_path_buf(), expiry_days),
    });
    app
}

fn stopped_app() -> Arc<FileBrowserApp> {
    FileBrowserApp::new(&FrameworkConfig::default())
}

fn direct(
    method: &str,
    query: &str,
    body: Option<Value>,
    auth: Option<AuthContext>,
) -> HttpRequest {
    HttpRequest {
        method: method.into(),
        path: String::new(),
        query: query.into(),
        headers: HashMap::new(),
        body: body
            .map(|v| serde_json::to_vec(&v).unwrap())
            .unwrap_or_default(),
        auth,
    }
}

fn direct_raw(
    method: &str,
    query: &str,
    body: Vec<u8>,
    auth: Option<AuthContext>,
) -> HttpRequest {
    HttpRequest {
        method: method.into(),
        path: String::new(),
        query: query.into(),
        headers: HashMap::new(),
        body,
        auth,
    }
}

fn http_req(
    method: &str,
    sub: &str,
    query: &str,
    body: Option<Value>,
    auth: Option<AuthContext>,
) -> HttpRequest {
    let mut r = direct(method, query, body, auth);
    r.path = format!("/api/filebrowser{sub}");
    r
}

fn body_json(resp: &HttpResponse) -> Value {
    serde_json::from_slice(&resp.body).unwrap_or(Value::Null)
}

fn write_file(path: &Path, contents: &[u8]) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, contents).unwrap();
}

fn zip_names(body: &[u8]) -> Vec<String> {
    let mut ar = zip::ZipArchive::new(std::io::Cursor::new(body.to_vec())).unwrap();
    (0..ar.len())
        .map(|i| ar.by_index(i).unwrap().name().to_string())
        .collect()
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

fn cfg_spaces(base: &Path) -> FrameworkConfig {
    FrameworkConfig {
        spaces: SpacesConfig {
            base_dirs: vec![base.to_string_lossy().into_owned()],
        },
        ..Default::default()
    }
}

fn cfg_one_share(root: &Path, grants: Vec<GrantDef>) -> FrameworkConfig {
    FrameworkConfig {
        shares: vec![share_def("s1", "Docs", root, "owner")],
        grants,
        ..Default::default()
    }
}

fn insert_link(
    app: &FileBrowserApp,
    token: &str,
    share_id: &str,
    prefix: &str,
    path: &str,
    is_dir: bool,
    created_by: &str,
) {
    app.shares.write().insert(
        token.into(),
        PublicLink {
            token: token.into(),
            share_id: share_id.into(),
            prefix: prefix.into(),
            path: path.into(),
            is_dir,
            name: path.into(),
            password_protected: false,
            password_hash: None,
            expires_ms: None,
            created_by: created_by.into(),
            created_ms: bytehive_filebrowser::now_ms(),
            download_count: 0,
        },
    );
}

// ---- space creation / adopt / delete / defs ----

#[test]
fn space_create_adopt_delete_routes_and_errors() {
    let tmp = TempDir::new().unwrap();
    let base = tmp.path().join("base");
    std::fs::create_dir_all(&base).unwrap();
    let root = tmp.path().join("root");
    std::fs::create_dir_all(&root).unwrap();
    let app = make_app(&root, cfg_spaces(&base));
    let admin = admin();
    let alice = alice();

    // Direct handler auth gates.
    let no_auth = direct("POST", "", Some(json!({"name": "Docs", "path": base.join("docs")})), None);
    assert_eq!(app.handle_create_space(&no_auth).status, 401);
    let non_admin = direct(
        "POST",
        "",
        Some(json!({"name": "Docs", "path": base.join("docs")})),
        Some(alice.clone()),
    );
    assert_eq!(app.handle_create_space(&non_admin).status, 403);

    // Validation branches.
    let bad_json = direct_raw("POST", "", b"not-json".to_vec(), Some(admin.clone()));
    assert_eq!(app.handle_create_space(&bad_json).status, 400);
    let missing_name = direct("POST", "", Some(json!({"path": base.join("x")})), Some(admin.clone()));
    assert_eq!(app.handle_create_space(&missing_name).status, 400);
    let missing_path = direct("POST", "", Some(json!({"name": "X"})), Some(admin.clone()));
    assert_eq!(app.handle_create_space(&missing_path).status, 400);
    let invalid_name = direct(
        "POST",
        "",
        Some(json!({"name": "bad/name", "path": base.join("x")})),
        Some(admin.clone()),
    );
    assert_eq!(app.handle_create_space(&invalid_name).status, 400);

    // Admin creates via HTTP route.
    let resp = app
        .handle_http(&http_req(
            "POST",
            "/spaces",
            "",
            Some(json!({"name": "Docs", "path": base.join("docs")})),
            Some(admin.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
    let docs_id = body_json(&resp)["share"]["id"].as_str().unwrap().to_string();

    // Duplicate via direct handler -> conflict from ShareError::Conflict.
    let dup = direct(
        "POST",
        "",
        Some(json!({"name": "docs", "path": base.join("docs2")})),
        Some(admin.clone()),
    );
    assert_eq!(app.handle_create_space(&dup).status, 409);

    // Adopt route with invalid JSON falls back to store share path and no name.
    let adopt_existing = app
        .handle_http(&http_req(
            "POST",
            &format!("/spaces/{docs_id}/adopt"),
            "",
            None,
            Some(admin.clone()),
        ))
        .unwrap();
    assert_eq!(adopt_existing.status, 200);
    assert_eq!(body_json(&adopt_existing)["share"]["id"], docs_id);

    // Adopt a fresh marker id with name + query path.
    let named_dir = base.join("named");
    std::fs::create_dir_all(&named_dir).unwrap();
    write_marker(
        &named_dir,
        &ShareMarker {
            share_id: "adopt-9".into(),
            state: MarkerState::Binding,
        },
    )
    .unwrap();
    let adopt_named = app
        .handle_http(&http_req(
            "POST",
            "/spaces/adopt-9/adopt",
            &format!("path={}", named_dir.display()),
            Some(json!({"name": "Named"})),
            Some(admin.clone()),
        ))
        .unwrap();
    assert_eq!(
        adopt_named.status,
        200,
        "body: {}",
        String::from_utf8_lossy(&adopt_named.body)
    );
    let j = body_json(&adopt_named);
    assert_eq!(j["share"]["id"], "adopt-9");
    assert_eq!(j["share"]["name"], "Named");
    assert_eq!(
        read_marker(&named_dir).unwrap().unwrap().state,
        MarkerState::Bound
    );

    // Adopt direct handler auth / no path / error branches.
    let adopt_no_auth = direct("POST", "", Some(json!({"path": named_dir})), None);
    assert_eq!(app.handle_adopt_space(&adopt_no_auth, "adopt-9").status, 401);
    let adopt_non_admin = direct(
        "POST",
        "",
        Some(json!({"path": named_dir})),
        Some(alice.clone()),
    );
    assert_eq!(app.handle_adopt_space(&adopt_non_admin, "adopt-9").status, 403);
    let adopt_no_path = direct_raw("POST", "", b"bad".to_vec(), Some(admin.clone()));
    assert_eq!(app.handle_adopt_space(&adopt_no_path, "ghost").status, 400);
    let adopt_bad = direct(
        "POST",
        "",
        Some(json!({"path": base.join("does-not-exist")})),
        Some(admin.clone()),
    );
    let bad_resp = app.handle_adopt_space(&adopt_bad, "ghost");
    assert!(
        bad_resp.status == 400 || bad_resp.status == 404,
        "unexpected status {}",
        bad_resp.status
    );

    // Delete space: auth/not-found/forbidden/success/again-404.
    let del_no_auth = direct("DELETE", "", None, None);
    assert_eq!(app.handle_delete_space(&del_no_auth, &docs_id).status, 401);
    let del_unknown = direct("DELETE", "", None, Some(admin.clone()));
    assert_eq!(app.handle_delete_space(&del_unknown, "ghost").status, 404);
    let del_forbidden = direct("DELETE", "", None, Some(alice.clone()));
    assert_eq!(app.handle_delete_space(&del_forbidden, &docs_id).status, 403);
    let del_ok = app
        .handle_http(&http_req(
            "DELETE",
            &format!("/spaces/{docs_id}"),
            "",
            None,
            Some(admin.clone()),
        ))
        .unwrap();
    assert_eq!(del_ok.status, 200);
    assert_eq!(body_json(&del_ok)["share"]["id"], docs_id);
    let del_again = direct("DELETE", "", None, Some(admin.clone()));
    assert_eq!(app.handle_delete_space(&del_again, &docs_id).status, 404);
}

#[test]
fn spaces_defs_no_auth_and_non_admin_owner() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().join("root");
    std::fs::create_dir_all(&root).unwrap();
    let cfg = FrameworkConfig {
        shares: vec![share_def("s1", "Owned", &root, "owner")],
        ..Default::default()
    };
    let app = make_app(&root, cfg);

    let no_auth = direct("GET", "", None, None);
    assert_eq!(app.handle_spaces_defs(&no_auth).status, 401);

    let owner = user_ctx("owner", &["user"]);
    let resp = app
        .handle_http(&http_req("GET", "/spaces-defs", "", None, Some(owner.clone())))
        .unwrap();
    assert_eq!(resp.status, 200);
    let j = body_json(&resp);
    let shares = j["shares"].as_array().unwrap();
    assert_eq!(shares.len(), 1);
    assert_eq!(shares[0]["role"], "editor");
    assert_eq!(shares[0]["regions"][0]["prefix"], "");

    // Owner can delete their own space.
    let del = app
        .handle_http(&http_req("DELETE", "/spaces/s1", "", None, Some(owner)))
        .unwrap();
    assert_eq!(del.status, 200);
}

#[test]
fn grant_handlers_validation_and_body_fallback() {
    let tmp = TempDir::new().unwrap();
    let base = tmp.path().join("base");
    std::fs::create_dir_all(&base).unwrap();
    let root = tmp.path().join("root");
    std::fs::create_dir_all(&root).unwrap();
    let app = make_app(&root, cfg_spaces(&base));
    let admin = admin();
    let alice = alice();

    // Create a share to grant against.
    let resp = app
        .handle_http(&http_req(
            "POST",
            "/spaces",
            "",
            Some(json!({"name": "Granted", "path": base.join("granted")})),
            Some(admin.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
    let sid = body_json(&resp)["share"]["id"].as_str().unwrap().to_string();

    // No-auth branches for all three direct handlers.
    assert_eq!(app.handle_list_space_grants(&direct("GET", "", None, None)).status, 401);
    assert_eq!(
        app.handle_add_space_grant(&direct("POST", "", None, None)).status,
        401
    );
    assert_eq!(
        app.handle_remove_space_grant(&direct("DELETE", "", None, None)).status,
        401
    );

    // list validation.
    assert_eq!(
        app.handle_list_space_grants(&direct("GET", "", None, Some(admin.clone()))).status,
        400
    );
    assert_eq!(
        app.handle_list_space_grants(&direct("GET", "share_id=", None, Some(admin.clone()))).status,
        400
    );
    assert_eq!(
        app.handle_list_space_grants(&direct("GET", "share_id=ghost", None, Some(admin.clone())))
            .status,
        404
    );

    // add validation.
    let add = |body: Value| {
        app.handle_add_space_grant(&direct("POST", "", Some(body), Some(admin.clone())))
    };
    assert_eq!(
        app.handle_add_space_grant(&direct_raw(
            "POST",
            "",
            b"nope".to_vec(),
            Some(admin.clone())
        ))
        .status,
        400
    );
    assert_eq!(add(json!({})).status, 400);
    assert_eq!(add(json!({"share_id": sid})).status, 400);
    assert_eq!(
        add(json!({"share_id": sid, "principal_type": "user"})).status,
        400
    );
    assert_eq!(
        add(json!({"share_id": sid, "principal_type": "user", "principal": "b"})).status,
        400
    );
    assert_eq!(
        add(json!({"share_id": sid, "principal_type": "user", "principal": "b", "role": "wizard"}))
            .status,
        400
    );
    assert_eq!(
        add(json!({"share_id": "ghost", "principal_type": "user", "principal": "b", "role": "viewer"}))
            .status,
        404
    );
    assert_eq!(
        app.handle_add_space_grant(&direct(
            "POST",
            "",
            Some(json!({"share_id": sid, "principal_type": "user", "principal": "b", "role": "viewer"})),
            Some(alice.clone())
        ))
        .status,
        403
    );
    let ok = add(json!({"share_id": sid, "principal_type": "user", "principal": "bob", "role": "viewer"}));
    assert_eq!(ok.status, 200);
    assert_eq!(body_json(&ok)["grant"]["principal"], "bob");
    // Duplicate -> Conflict via share_err_response.
    assert_eq!(
        add(json!({"share_id": sid, "principal_type": "user", "principal": "bob", "role": "viewer"}))
            .status,
        409
    );
    // Invalid principal_type -> Invalid via share_err_response.
    assert_eq!(
        add(json!({"share_id": sid, "principal_type": "team", "principal": "bob", "role": "viewer", "prefix": "x"}))
            .status,
        400
    );

    // remove validation.
    let rem = |req: HttpRequest| app.handle_remove_space_grant(&req);
    assert_eq!(
        rem(direct_raw(
            "DELETE",
            "",
            b"bad".to_vec(),
            Some(admin.clone())
        ))
        .status,
        400
    );
    assert_eq!(
        rem(direct("DELETE", "share_id=", None, Some(admin.clone()))).status,
        400
    );
    assert_eq!(
        rem(direct(
            "DELETE",
            "share_id=ghost&principal_type=user&principal=bob&prefix=",
            None,
            Some(admin.clone())
        ))
        .status,
        404
    );
    assert_eq!(
        rem(direct(
            "DELETE",
            &format!("share_id={sid}&principal_type=user&principal=bob&prefix="),
            None,
            Some(alice.clone())
        ))
        .status,
        403
    );
    assert_eq!(
        rem(direct(
            "DELETE",
            &format!("share_id={sid}&principal_type=user&principal=nobody&prefix="),
            None,
            Some(admin.clone())
        ))
        .status,
        404
    );
    // Success using JSON body (no query params).
    let removed = rem(direct(
        "DELETE",
        "",
        Some(json!({"share_id": sid, "principal_type": "user", "principal": "bob", "prefix": ""})),
        Some(admin.clone()),
    ));
    assert_eq!(removed.status, 200);
    assert_eq!(body_json(&removed)["grant"]["principal"], "bob");
}

// ---- share creation / link context / batch share ----

#[test]
fn legacy_create_and_batch_share_branches() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().to_path_buf();
    write_file(&root.join("a.txt"), b"aaa");
    write_file(&root.join("adir/inner.txt"), b"inner");
    std::os::unix::fs::symlink(root.join("a.txt"), root.join("link.txt")).unwrap();
    let app = make_app(&root, FrameworkConfig::default());

    // create_share: invalid JSON, root path, directory share.
    assert_eq!(
        app.handle_create_share(&direct_raw("POST", "", b"bad".to_vec(), None), "alice")
            .status,
        400
    );
    assert_eq!(
        app.handle_create_share(&direct("POST", "", Some(json!({"path": "/"})), None), "alice")
            .status,
        404
    );
    let dir_share = app.handle_create_share(
        &direct("POST", "", Some(json!({"path": "adir"})), None),
        "alice",
    );
    assert_eq!(dir_share.status, 200);
    let j = body_json(&dir_share);
    let token = j["token"].as_str().unwrap().to_string();
    assert_eq!(app.shares.read().get(&token).unwrap().is_dir, true);

    // batch_share validation.
    assert_eq!(
        app.handle_batch_share(&direct_raw("POST", "", b"bad".to_vec(), None), "alice")
            .status,
        400
    );
    let stopped = stopped_app();
    assert_eq!(
        stopped
            .handle_batch_share(
                &direct("POST", "", Some(json!({"paths": ["a.txt"]})), None),
                "alice"
            )
            .status,
        500
    );
    assert_eq!(
        app.handle_batch_share(&direct("POST", "", Some(json!({})), None), "alice")
            .status,
        400
    );
    assert_eq!(
        app.handle_batch_share(&direct("POST", "", Some(json!({"paths": []})), None), "alice")
            .status,
        400
    );
    let too_many: Vec<String> = (0..101).map(|i| format!("f{i}")).collect();
    assert_eq!(
        app.handle_batch_share(
            &direct("POST", "", Some(json!({"paths": too_many})), None),
            "alice"
        )
        .status,
        400
    );

    // Mixed success/failure batch with password + expiry.
    let resp = app.handle_batch_share(
        &direct(
            "POST",
            "",
            Some(json!({
                "paths": ["a.txt", "missing.txt", "../x", "/", "link.txt", "adir"],
                "password": "pw",
                "expires_hours": 2
            })),
            None,
        ),
        "alice",
    );
    assert_eq!(resp.status, 200);
    let j = body_json(&resp);
    assert_eq!(j["shares"].as_array().unwrap().len(), 2);
    assert_eq!(j["failed"].as_array().unwrap().len(), 4);
    let token = j["shares"][0]["token"].as_str().unwrap().to_string();
    let link = app.shares.read().get(&token).cloned().unwrap();
    assert!(link.password_protected);
    assert!(link.expires_ms.is_some());
}

#[test]
fn shares_mode_create_and_batch_share_and_headers() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().to_path_buf();
    write_file(&root.join("a.txt"), b"aaa");
    let cfg = cfg_one_share(
        &root,
        vec![
            grant("s1", "user", "bob", "viewer", ""),
            grant("s1", "user", "eve", "editor", ""),
        ],
    );
    let app = make_app(&root, cfg);
    let bob = user_ctx("bob", &["user"]);
    let eve = user_ctx("eve", &["user"]);

    // Direct create_share without auth in shares mode -> 401 from link_share_ctx.
    let no_auth = direct("POST", "", Some(json!({"share": "s1", "prefix": "a.txt"})), None);
    assert_eq!(app.handle_create_share(&no_auth, "eve").status, 401);
    // Unknown share -> 404.
    let ghost = direct(
        "POST",
        "",
        Some(json!({"share": "ghost", "prefix": "a.txt"})),
        Some(eve.clone()),
    );
    assert_eq!(app.handle_create_share(&ghost, "eve").status, 404);

    // Query param share selection.
    let by_query = app.handle_create_share(
        &direct(
            "POST",
            "share=s1",
            Some(json!({"prefix": "a.txt"})),
            Some(eve.clone()),
        ),
        "eve",
    );
    assert_eq!(by_query.status, 200);
    assert_eq!(body_json(&by_query)["share"]["share_id"], "s1");
    assert_eq!(body_json(&by_query)["share"]["prefix"], "a.txt");

    // x-bytehive-share header selection.
    let mut by_header = direct("POST", "", Some(json!({"prefix": "a.txt"})), Some(eve.clone()));
    by_header
        .headers
        .insert("x-bytehive-share".into(), "s1".into());
    assert_eq!(app.handle_create_share(&by_header, "eve").status, 200);
    // share header fallback.
    let mut by_share_header = direct("POST", "", Some(json!({"prefix": "a.txt"})), Some(eve.clone()));
    by_share_header
        .headers
        .insert("share".into(), "s1".into());
    assert_eq!(app.handle_create_share(&by_share_header, "eve").status, 200);

    // Batch share in shares mode.
    let no_auth_batch = direct("POST", "", Some(json!({"paths": ["a.txt"]})), None);
    assert_eq!(app.handle_batch_share(&no_auth_batch, "eve").status, 401);
    let viewer_batch = app
        .handle_http(&http_req(
            "POST",
            "/batch-share",
            "share=s1",
            Some(json!({"paths": ["a.txt"]})),
            Some(bob),
        ))
        .unwrap();
    assert_eq!(viewer_batch.status, 200);
    let j = body_json(&viewer_batch);
    assert_eq!(j["shares"].as_array().unwrap().len(), 0);
    assert_eq!(j["failed"].as_array().unwrap().len(), 1);
    assert!(j["failed"][0]["error"]
        .as_str()
        .unwrap()
        .contains("editor role required"));

    let editor_batch = app
        .handle_http(&http_req(
            "POST",
            "/batch-share",
            "share=s1",
            Some(json!({"paths": ["a.txt", "ghost.txt", "/"]})),
            Some(eve),
        ))
        .unwrap();
    assert_eq!(editor_batch.status, 200);
    let j = body_json(&editor_batch);
    assert_eq!(j["shares"].as_array().unwrap().len(), 1);
    assert_eq!(j["shares"][0]["share_id"], "s1");
    assert_eq!(j["shares"][0]["prefix"], "a.txt");
    assert_eq!(j["failed"].as_array().unwrap().len(), 2);
}

#[test]
fn symlink_root_handler_open_errors() {
    let tmp = TempDir::new().unwrap();
    let real = tmp.path().join("real");
    std::fs::create_dir_all(&real).unwrap();
    write_file(&real.join("f.txt"), b"data");
    let link = tmp.path().join("rootlink");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let app = make_app(&link, FrameworkConfig::default());

    assert_eq!(app.handle_ls(&direct("GET", "", None, None)).status, 400);
    assert_eq!(
        app.handle_download(&direct("GET", "path=f.txt", None, None)).status,
        400
    );
    assert_eq!(
        app.handle_upload(&direct_raw("POST", "name=f.txt", b"x".to_vec(), None))
            .status,
        400
    );
    assert_eq!(
        app.handle_mkdir(&direct("POST", "", Some(json!({"path": "d"})), None))
            .status,
        400
    );
    assert_eq!(
        app.handle_delete(&direct("DELETE", "path=f.txt", None, None)).status,
        400
    );
    assert_eq!(
        app.handle_download_zip(&direct("POST", "", Some(json!({"paths": ["f.txt"]})), None))
            .status,
        400
    );
    assert_eq!(
        app.handle_batch_delete(
            &direct("POST", "", Some(json!({"paths": ["f.txt"]})), None),
            "u"
        )
        .status,
        400
    );
    assert_eq!(
        app.handle_rename(&direct(
            "POST",
            "",
            Some(json!({"from": "f.txt", "to": "g.txt"})),
            None
        ))
        .status,
        400
    );
    assert_eq!(
        app.handle_create_share(&direct("POST", "", Some(json!({"path": "f.txt"})), None), "alice")
            .status,
        400
    );
    assert_eq!(
        app.handle_batch_share(
            &direct("POST", "", Some(json!({"paths": ["f.txt"]})), None),
            "alice"
        )
        .status,
        400
    );
    assert_eq!(
        app.handle_preview(&direct("GET", "path=f.txt", None, None)).status,
        400
    );
    assert_eq!(
        app.handle_read(&direct("GET", "path=f.txt", None, None)).status,
        400
    );
    assert_eq!(
        app.handle_write(&direct(
            "POST",
            "",
            Some(json!({"path": "f.txt", "content": "x"})),
            None
        ))
        .status,
        400
    );
    assert_eq!(
        app.handle_copy(&direct(
            "POST",
            "",
            Some(json!({"from": "f.txt", "to": "g.txt"})),
            None
        ))
        .status,
        400
    );
    assert_eq!(
        app.handle_batch_copy(&direct(
            "POST",
            "",
            Some(json!({"copies": [{"from": "f.txt", "to": "g.txt"}]})),
            None
        ))
        .status,
        400
    );
    assert_eq!(
        app.handle_search(&direct("GET", "q=f", None, None)).status,
        400
    );
    assert_eq!(
        app.handle_detect(&direct("GET", "path=f.txt", None, None)).status,
        400
    );

    // Public share access also fails root open with an HTML error page.
    insert_link(&app, "toksym", "", "", "f.txt", false, "alice");
    let resp = app.handle_share_access(&direct("GET", "", None, None), "toksym");
    assert!(resp.content_type.contains("text/html"));
}

// ---- upload / mkdir / delete / download / zip ----

#[test]
fn upload_mkdir_delete_download_edge_cases() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().to_path_buf();
    write_file(&root.join("file.txt"), b"x");
    std::fs::create_dir_all(root.join("adir")).unwrap();
    write_file(&root.join("outside.txt"), b"out");
    std::os::unix::fs::symlink(root.join("outside.txt"), root.join("link.txt")).unwrap();
    let app = make_app(&root, FrameworkConfig::default());

    // Upload target is a file -> 500.
    let resp = app.handle_upload(&direct_raw(
        "POST",
        "dir=file.txt&name=up.txt",
        b"data".to_vec(),
        None,
    ));
    assert_eq!(resp.status, 500);
    // Upload over a symlink destination -> 400.
    let resp = app.handle_upload(&direct_raw(
        "POST",
        "name=link.txt",
        b"data".to_vec(),
        None,
    ));
    assert_eq!(resp.status, 400);
    // Upload name collides with an existing directory -> write_atomic error 500.
    let resp = app.handle_upload(&direct_raw("POST", "name=adir", b"data".to_vec(), None));
    assert_eq!(resp.status, 500);

    // mkdir root path returns ok without creating anything.
    let resp = app.handle_mkdir(&direct("POST", "", Some(json!({"path": "/"})), None));
    assert_eq!(resp.status, 200);
    assert_eq!(body_json(&resp)["path"], "/");
    let resp = app.handle_mkdir(&direct("POST", "", Some(json!({"path": ""})), None));
    assert_eq!(resp.status, 200);
    // mkdir existing file -> create_dir_all error 500.
    let resp = app.handle_mkdir(&direct("POST", "", Some(json!({"path": "file.txt"})), None));
    assert_eq!(resp.status, 500);

    // Delete root path is rejected.
    assert_eq!(
        app.handle_delete(&direct("DELETE", "path=", None, None)).status,
        400
    );
    // Download root zips the whole root.
    let resp = app.handle_download(&direct("GET", "path=/", None, None));
    assert_eq!(resp.status, 200);
    assert_eq!(resp.content_type, "application/zip");
    assert!(zip_names(&resp.body).iter().any(|n| n == "file.txt"));
    // Download missing middle path returns 500 not found.
    let resp = app.handle_download(&direct("GET", "path=ghost.txt", None, None));
    assert_eq!(resp.status, 500);

    // download_zip validation errors.
    assert_eq!(
        app.handle_download_zip(&direct_raw("POST", "", b"bad".to_vec(), None))
            .status,
        400
    );
    assert_eq!(
        app.handle_download_zip(&direct("POST", "", Some(json!({})), None))
            .status,
        400
    );
    assert_eq!(
        app.handle_download_zip(&direct("POST", "", Some(json!({"paths": []})), None))
            .status,
        400
    );
    assert_eq!(
        app.handle_download_zip(&direct("POST", "", Some(json!({"paths": ["ghost"]})), None))
            .status,
        400
    );
}

#[test]
fn legacy_mutation_and_search_error_branches() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().to_path_buf();
    write_file(&root.join("del.txt"), b"del");
    write_file(&root.join("orig.txt"), b"orig");
    write_file(&root.join("orig2.txt"), b"orig2");
    write_file(&root.join("afile"), b"afile");
    write_file(&root.join("sub/nested.txt"), b"nested");
    write_file(&root.join("fresh.txt"), b"fresh");
    std::os::unix::fs::symlink(root.join("orig.txt"), root.join("link.txt")).unwrap();
    let app = make_app(&root, FrameworkConfig::default());

    // batch delete validation + mixed results.
    assert_eq!(
        app.handle_batch_delete(&direct_raw("POST", "", b"bad".to_vec(), None), "u")
            .status,
        400
    );
    assert_eq!(
        app.handle_batch_delete(&direct("POST", "", Some(json!({})), None), "u")
            .status,
        400
    );
    assert_eq!(
        app.handle_batch_delete(&direct("POST", "", Some(json!({"paths": []})), None), "u")
            .status,
        400
    );
    let many: Vec<String> = (0..501).map(|i| format!("p{i}")).collect();
    assert_eq!(
        app.handle_batch_delete(
            &direct("POST", "", Some(json!({"paths": many})), None),
            "u"
        )
        .status,
        400
    );
    let resp = app.handle_batch_delete(
        &direct(
            "POST",
            "",
            Some(json!({"paths": ["del.txt", "missing.txt", "../x", "/", "link.txt"]})),
            None,
        ),
        "",
    );
    assert_eq!(resp.status, 200);
    let j = body_json(&resp);
    assert_eq!(j["deleted"], 1);
    assert_eq!(j["requested"], 5);
    assert_eq!(j["failed"].as_array().unwrap().len(), 4);
    assert!(!root.join("del.txt").exists());

    // rename error branches.
    assert_eq!(
        app.handle_rename(&direct_raw("POST", "", b"bad".to_vec(), None))
            .status,
        400
    );
    assert_eq!(
        app.handle_rename(&direct("POST", "", Some(json!({"from": "/", "to": "x"})), None))
            .status,
        400
    );
    assert_eq!(
        app.handle_rename(&direct("POST", "", Some(json!({"from": "orig.txt", "to": "/"})), None))
            .status,
        400
    );
    assert_eq!(
        app.handle_rename(&direct(
            "POST",
            "",
            Some(json!({"from": "orig.txt", "to": "../escape"})),
            None
        ))
        .status,
        400
    );
    assert_eq!(
        app.handle_rename(&direct(
            "POST",
            "",
            Some(json!({"from": "ghost.txt", "to": "new.txt"})),
            None
        ))
        .status,
        500
    );

    // preview root/missing.
    assert_eq!(
        app.handle_preview(&direct("GET", "path=/", None, None)).status,
        400
    );
    assert_eq!(
        app.handle_preview(&direct("GET", "path=ghost.txt", None, None))
            .status,
        500
    );

    // read root/missing/too-large/sniff-text/invalid-utf8/unreadable.
    assert_eq!(
        app.handle_read(&direct("GET", "path=/", None, None)).status,
        400
    );
    assert_eq!(
        app.handle_read(&direct("GET", "path=ghost.txt", None, None)).status,
        500
    );
    let big = std::fs::File::create(root.join("big.txt")).unwrap();
    big.set_len(2 * 1024 * 1024 + 1).unwrap();
    assert_eq!(
        app.handle_read(&direct("GET", "path=big.txt", None, None)).status,
        400
    );
    write_file(&root.join("notes.xyz"), b"hello world");
    let resp = app.handle_read(&direct("GET", "path=notes.xyz", None, None));
    assert_eq!(resp.status, 200);
    assert_eq!(body_json(&resp)["content"], "hello world");
    write_file(&root.join("latin.txt"), &[0xff, 0xfe, b'a']);
    let resp = app.handle_read(&direct("GET", "path=latin.txt", None, None));
    assert_eq!(resp.status, 200);
    assert!(body_json(&resp)["content"].as_str().unwrap().contains('\u{fffd}'));
    let unreadable = root.join("blob.xyz");
    write_file(&unreadable, b"data");
    std::fs::set_permissions(&unreadable, std::os::unix::fs::PermissionsExt::from_mode(0o000)).unwrap();
    let resp = app.handle_read(&direct("GET", "path=blob.xyz&force=1", None, None));
    std::fs::set_permissions(&unreadable, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
    assert_eq!(resp.status, 500);

    // write root/traversal/existing unknown ext sniffed as text.
    assert_eq!(
        app.handle_write(&direct(
            "POST",
            "",
            Some(json!({"path": "/", "content": "x"})),
            None
        ))
        .status,
        400
    );
    assert_eq!(
        app.handle_write(&direct(
            "POST",
            "",
            Some(json!({"path": "../escape", "content": "x"})),
            None
        ))
        .status,
        400
    );
    write_file(&root.join("existing.xyz"), b"plain text");
    let resp = app.handle_write(&direct(
        "POST",
        "",
        Some(json!({"path": "existing.xyz", "content": "updated"})),
        None,
    ));
    assert_eq!(resp.status, 200);
    assert_eq!(std::fs::read_to_string(root.join("existing.xyz")).unwrap(), "updated");

    // copy root paths + nested parent creation.
    for body in [
        json!({"from": "/", "to": "x"}),
        json!({"from": "orig.txt", "to": "/"}),
    ] {
        assert_eq!(
            app.handle_copy(&direct("POST", "", Some(body), None)).status,
            400
        );
    }
    let resp = app.handle_copy(&direct(
        "POST",
        "",
        Some(json!({"from": "orig.txt", "to": "new/sub/copy.txt"})),
        None,
    ));
    assert_eq!(resp.status, 200);
    assert_eq!(std::fs::read(root.join("new/sub/copy.txt")).unwrap(), b"orig");

    // batch copy shapes and errors.
    assert_eq!(
        app.handle_batch_copy(&direct_raw("POST", "", b"bad".to_vec(), None))
            .status,
        400
    );
    assert_eq!(
        app.handle_batch_copy(&direct("POST", "", Some(json!({"copies": []})), None))
            .status,
        400
    );
    assert_eq!(
        app.handle_batch_copy(&direct(
            "POST",
            "",
            Some(json!({"copies": [{"from": "", "to": ""}]})),
            None
        ))
        .status,
        400
    );
    assert_eq!(
        app.handle_batch_copy(&direct("POST", "", Some(json!({"paths": []})), None))
            .status,
        400
    );
    assert_eq!(
        app.handle_batch_copy(&direct("POST", "", Some(json!({})), None))
            .status,
        400
    );
    let many_paths: Vec<String> = (0..501).map(|i| format!("p{i}")).collect();
    assert_eq!(
        app.handle_batch_copy(
            &direct("POST", "", Some(json!({"paths": many_paths})), None)
        )
        .status,
        400
    );
    assert_eq!(
        app.handle_batch_copy(&direct(
            "POST",
            "",
            Some(json!({"paths": ["orig.txt"], "dest_dir": "../escape"})),
            None
        ))
        .status,
        400
    );
    assert_eq!(
        app.handle_batch_copy(&direct(
            "POST",
            "",
            Some(json!({"paths": ["orig.txt"], "dest_dir": "afile"})),
            None
        ))
        .status,
        400
    );
    let resp = app.handle_batch_copy(&direct(
        "POST",
        "",
        Some(json!({"paths": ["orig.txt", "sub/nested.txt"], "dest_dir": "newdest"})),
        None,
    ));
    assert_eq!(resp.status, 200);
    assert_eq!(body_json(&resp)["copied"].as_array().unwrap().len(), 2);
    assert_eq!(std::fs::read(root.join("newdest/orig.txt")).unwrap(), b"orig");
    assert_eq!(
        std::fs::read(root.join("newdest/nested.txt")).unwrap(),
        b"nested"
    );
    // dest_dir empty uses the base name at the root.
    let resp = app.handle_batch_copy(&direct(
        "POST",
        "",
        Some(json!({"paths": ["sub/nested.txt"], "dest_dir": ""})),
        None,
    ));
    assert_eq!(resp.status, 200);
    assert_eq!(std::fs::read(root.join("nested.txt")).unwrap(), b"nested");

    // batch copy failure branches via copies shape.
    let failed = app.handle_batch_copy(&direct(
        "POST",
        "",
        Some(json!({"copies": [
            {"from": "/", "to": "x1"},
            {"from": "../bad", "to": "x2"},
            {"from": "orig2.txt", "to": "/"},
            {"from": "orig2.txt", "to": "../bad"},
            {"from": "ghost.txt", "to": "ghostcopy"},
            {"from": "orig2.txt", "to": "afile"}
        ]})),
        None,
    ));
    assert_eq!(failed.status, 200);
    assert_eq!(body_json(&failed)["copied"].as_array().unwrap().len(), 0);
    assert_eq!(body_json(&failed)["failed"].as_array().unwrap().len(), 6);
    let ok = app.handle_batch_copy(&direct(
        "POST",
        "",
        Some(json!({"copies": [{"from": "orig2.txt", "to": "newsub/deep/copy2.txt"}]})),
        None,
    ));
    assert_eq!(ok.status, 200);
    assert_eq!(body_json(&ok)["copied"].as_array().unwrap().len(), 1);
    assert_eq!(std::fs::read(root.join("newsub/deep/copy2.txt")).unwrap(), b"orig2");
    // Too many copies (>500).
    let copies: Vec<Value> = (0..501)
        .map(|_| json!({"from": "orig.txt", "to": "dup.txt"}))
        .collect();
    assert_eq!(
        app.handle_batch_copy(&direct("POST", "", Some(json!({"copies": copies})), None))
            .status,
        400
    );

    // search validation and parameters.
    assert_eq!(
        app.handle_search(&direct("GET", "q=", None, None)).status,
        400
    );
    assert_eq!(
        app.handle_search(&direct("GET", "q=x&path=orig.txt", None, None)).status,
        400
    );
    assert_eq!(
        app.handle_search(&direct("GET", "q=x&path=ghost", None, None)).status,
        400
    );
    assert_eq!(
        app.handle_search(&direct("GET", "q=x&path=../bad", None, None)).status,
        400
    );
    let resp = app.handle_search(&direct(
        "GET",
        "q=matrix&path=sub&max_results=notanumber",
        None,
        None,
    ));
    assert_eq!(resp.status, 200);
    let resp = app.handle_search(&direct("GET", "q=orig&max_results=9999", None, None));
    assert_eq!(resp.status, 200);

    // detect root/traversal/cache-hit/stale.
    assert_eq!(
        app.handle_detect(&direct("GET", "path=/", None, None)).status,
        404
    );
    assert_eq!(
        app.handle_detect(&direct("GET", "path=../bad", None, None)).status,
        400
    );
    let cache_dir = root.join("cached");
    write_file(&cache_dir.join("inner.txt"), b"12345");
    cached_dir_size(&cache_dir, DIR_SIZE_MAX_ENTRIES, &app.dir_size_cache);
    let resp = app.handle_detect(&direct("GET", "path=cached", None, None));
    assert_eq!(resp.status, 200);
    let j = body_json(&resp);
    assert_eq!(j["size_pending"], false);
    assert_eq!(j["total_size"], 5);
    assert_eq!(j["file_count"], 1);
    {
        let mut guard = app.dir_size_cache.write();
        if let Some(e) = guard.get_mut(&cache_dir) {
            e.computed_at =
                std::time::Instant::now() - DIR_SIZE_CACHE_TTL - std::time::Duration::from_secs(1);
        }
    }
    let resp = app.handle_detect(&direct("GET", "path=cached", None, None));
    assert_eq!(resp.status, 200);
    assert_eq!(body_json(&resp)["total_size"], 5);
    assert_eq!(body_json(&resp)["size_pending"], false);

    // Thumb delegates to preview.
    let resp = app.handle_thumb(&direct("GET", "path=orig.txt", None, None));
    assert_eq!(resp.status, 200);
    assert!(resp
        .headers
        .get("content-disposition")
        .unwrap()
        .starts_with("inline"));
}

// ---- public share access ----

#[test]
fn share_access_legacy_paths_and_directories() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().to_path_buf();
    write_file(&root.join("dir/inner.txt"), b"inner");
    write_file(&root.join("dir/sub/deep.txt"), b"deep");
    let unreadable = root.join("unreadable.txt");
    write_file(&unreadable, b"secret");
    std::fs::set_permissions(&unreadable, std::os::unix::fs::PermissionsExt::from_mode(0o000)).unwrap();
    let app = make_app(&root, FrameworkConfig::default());

    // Directory share zips contents.
    insert_link(&app, "dirtok", "", "", "dir", true, "alice");
    let resp = app
        .handle_http(&http_req("GET", "/s/dirtok/", "", None, None))
        .unwrap();
    assert_eq!(resp.status, 200);
    let names = zip_names(&resp.body);
    assert!(names.iter().any(|n| n == "inner.txt"));
    assert!(names.iter().any(|n| n == "sub/deep.txt"));

    // Root path share -> resolve_rel None -> HTML not found page.
    insert_link(&app, "roottok", "", "", "/", false, "alice");
    let resp = app.handle_share_access(&direct("GET", "", None, None), "roottok");
    assert!(resp.content_type.contains("text/html"));
    // Traversal path -> parse error page.
    insert_link(&app, "badtok", "", "", "../secret", false, "alice");
    let resp = app.handle_share_access(&direct("GET", "", None, None), "badtok");
    assert!(resp.content_type.contains("text/html"));
    // Unreadable file -> 500.
    insert_link(&app, "notok", "", "", "unreadable.txt", false, "alice");
    let resp = app.handle_share_access(&direct("GET", "", None, None), "notok");
    std::fs::set_permissions(&unreadable, std::os::unix::fs::PermissionsExt::from_mode(0o644)).unwrap();
    assert_eq!(resp.status, 500);
}

#[test]
fn share_access_shares_mode_revalidation_and_filters() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().to_path_buf();
    write_file(&root.join("a.txt"), b"content");
    write_file(&root.join("dir/visible.txt"), b"visible");
    write_file(&root.join("dir/secret/hidden.txt"), b"hidden");
    let cfg = cfg_one_share(
        &root,
        vec![
            grant("s1", "user", "bob", "viewer", ""),
            grant("s1", "user", "bob", "none", "dir/secret"),
        ],
    );
    let app = make_app(&root, cfg);

    // Legacy link (no share_id) in shares mode -> 404.
    insert_link(&app, "oldtok", "", "", "a.txt", false, "bob");
    assert_eq!(
        app.handle_share_access(&direct("GET", "", None, None), "oldtok").status,
        404
    );
    // Unknown share id -> 404.
    insert_link(&app, "ghostshare", "nope", "a.txt", "a.txt", false, "bob");
    assert_eq!(
        app.handle_share_access(&direct("GET", "", None, None), "ghostshare").status,
        404
    );
    // admin fallback groups when auth_service is not configured.
    insert_link(&app, "admintok", "s1", "a.txt", "a.txt", false, "admin");
    let resp = app.handle_share_access(&direct("GET", "", None, None), "admintok");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"content");
    // Empty prefix targets share.path (absolute) -> role none -> 404.
    insert_link(&app, "noprefix", "s1", "", "a.txt", false, "carol");
    assert_eq!(
        app.handle_share_access(&direct("GET", "", None, None), "noprefix").status,
        404
    );
    // Prefix "/" parses to root -> root_role viewer -> allowed.
    insert_link(&app, "rootpref", "s1", "/", "a.txt", false, "bob");
    let resp = app.handle_share_access(&direct("GET", "", None, None), "rootpref");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"content");
    // Invalid prefix -> Role::None -> 404.
    insert_link(&app, "badpref", "s1", "../bad", "a.txt", false, "bob");
    assert_eq!(
        app.handle_share_access(&direct("GET", "", None, None), "badpref").status,
        404
    );
    // Filtered directory zip respects none grant inside share.
    insert_link(&app, "bobdir", "s1", "dir", "dir", true, "bob");
    let resp = app.handle_share_access(&direct("GET", "", None, None), "bobdir");
    assert_eq!(resp.status, 200);
    let names = zip_names(&resp.body);
    assert!(names.iter().any(|n| n.ends_with("visible.txt")), "names: {names:?}");
    assert!(
        !names.iter().any(|n| n.contains("secret") || n.contains("hidden")),
        "leaked: {names:?}"
    );
}

// ---- trash handlers ----

fn rewrite_trash_timestamps(root: &Path, deleted_at_ms: u64) {
    let index = root.join(".bh_filesync/trash/index.json");
    let mut entries: Vec<Value> =
        serde_json::from_slice(&std::fs::read(&index).unwrap()).unwrap();
    for e in &mut entries {
        e["deleted_at_ms"] = json!(deleted_at_ms);
    }
    std::fs::write(&index, serde_json::to_vec(&entries).unwrap()).unwrap();
}

#[test]
fn legacy_trash_flow_restore_dest_purge_empty_expired() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().to_path_buf();
    let app = make_app_with_expiry(&root, FrameworkConfig::default(), Some(1));

    // Delete one file and list trash.
    write_file(&root.join("one.txt"), b"one");
    assert_eq!(
        app.handle_delete(&direct("DELETE", "path=one.txt", None, None)).status,
        200
    );
    let list = app.handle_trash_list(&direct("GET", "", None, None));
    assert_eq!(list.status, 200);
    let entries = body_json(&list)["entries"].as_array().unwrap().clone();
    assert_eq!(entries.len(), 1);
    let id = entries[0]["id"].as_str().unwrap().to_string();

    // Restore with a relative dest.
    let resp = app.handle_trash_restore(
        &id,
        &direct("POST", "", Some(json!({"dest": "restored.txt"})), None),
    );
    assert_eq!(resp.status, 200);
    assert_eq!(body_json(&resp)["path"], "restored.txt");
    assert!(root.join("restored.txt").exists());

    // Restore destination conflict -> 409.
    write_file(&root.join("two.txt"), b"two");
    write_file(&root.join("existing.txt"), b"existing");
    app.handle_delete(&direct("DELETE", "path=two.txt", None, None));
    let list = app.handle_trash_list(&direct("GET", "", None, None));
    let id2 = body_json(&list)["entries"][0]["id"].as_str().unwrap().to_string();
    let resp = app.handle_trash_restore(
        &id2,
        &direct("POST", "", Some(json!({"dest": "existing.txt"})), None),
    );
    assert_eq!(resp.status, 409);

    // Unknown restore id -> 400.
    let resp = app.handle_trash_restore("missing-id", &direct("POST", "", None, None));
    assert_eq!(resp.status, 400);

    // Purge entry then purge again -> 404.
    let resp = app.handle_trash_purge_entry(&id2, &direct("DELETE", "", None, None));
    assert_eq!(resp.status, 200);
    let resp = app.handle_trash_purge_entry(&id2, &direct("DELETE", "", None, None));
    assert_eq!(resp.status, 404);

    // Empty with no entries then with entries.
    let resp = app.handle_trash_empty(&direct("DELETE", "", None, None));
    assert_eq!(resp.status, 200);
    assert_eq!(body_json(&resp)["purged"], 0);
    write_file(&root.join("four.txt"), b"four");
    write_file(&root.join("five.txt"), b"five");
    app.handle_delete(&direct("DELETE", "path=four.txt", None, None));
    app.handle_delete(&direct("DELETE", "path=five.txt", None, None));
    let resp = app.handle_trash_empty(&direct("DELETE", "", None, None));
    assert_eq!(resp.status, 200);
    assert_eq!(body_json(&resp)["purged"], 2);

    // Purge expired: age an entry by rewriting trash index timestamps.
    write_file(&root.join("six.txt"), b"six");
    app.handle_delete(&direct("DELETE", "path=six.txt", None, None));
    rewrite_trash_timestamps(&root, 0);
    let resp = app.handle_trash_purge_expired(&direct("POST", "", None, None));
    assert_eq!(resp.status, 200);
    assert_eq!(body_json(&resp)["purged"], 1);
    let resp = app.handle_trash_purge_expired(&direct("POST", "", None, None));
    assert_eq!(resp.status, 200);
    assert_eq!(body_json(&resp)["purged"], 0);
}

#[test]
fn stopped_trash_handlers_return_500() {
    let app = stopped_app();
    assert_eq!(app.handle_trash_list(&direct("GET", "", None, None)).status, 500);
    assert_eq!(
        app.handle_trash_restore("id", &direct("POST", "", None, None)).status,
        500
    );
    assert_eq!(
        app.handle_trash_purge_entry("id", &direct("DELETE", "", None, None)).status,
        500
    );
    assert_eq!(app.handle_trash_empty(&direct("DELETE", "", None, None)).status, 500);
    assert_eq!(
        app.handle_trash_purge_expired(&direct("POST", "", None, None)).status,
        500
    );
}

#[test]
fn shares_trash_visibility_editor_restore_purge_and_gates() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().to_path_buf();
    write_file(&root.join("a.txt"), b"a");
    write_file(&root.join("b.txt"), b"b");
    let cfg = cfg_one_share(
        &root,
        vec![
            grant("s1", "user", "bob", "editor", ""),
            grant("s1", "user", "vic", "viewer", ""),
        ],
    );
    let app = make_app(&root, cfg);
    let owner = user_ctx("owner", &["user"]);
    let bob = user_ctx("bob", &["user"]);
    let vic = user_ctx("vic", &["user"]);

    // Owner deletes a file into trash.
    let resp = app
        .handle_http(&http_req(
            "DELETE",
            "/delete",
            "share=s1&path=a.txt",
            None,
            Some(owner.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200);

    // Editor sees trash entries, viewer sees none.
    let resp = app
        .handle_http(&http_req("GET", "/trash", "share=s1", None, Some(bob.clone())))
        .unwrap();
    assert_eq!(resp.status, 200);
    let entries = body_json(&resp)["entries"].as_array().unwrap().clone();
    assert_eq!(entries.len(), 1);
    let id = entries[0]["id"].as_str().unwrap().to_string();
    let resp = app
        .handle_http(&http_req("GET", "/trash", "share=s1", None, Some(vic.clone())))
        .unwrap();
    assert!(body_json(&resp)["entries"].as_array().unwrap().is_empty());

    // Editor restores to relative dest.
    let resp = app
        .handle_http(&http_req(
            "POST",
            &format!("/trash/{id}/restore"),
            "share=s1",
            Some(json!({"dest": "moved.txt"})),
            Some(bob.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
    assert!(root.join("moved.txt").exists());

    // Exercise absolute dest inside root (ACL strips prefix) -> restore rejects abs dest.
    let resp = app
        .handle_http(&http_req(
            "DELETE",
            "/delete",
            "share=s1&path=moved.txt",
            None,
            Some(owner.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
    let resp = app
        .handle_http(&http_req("GET", "/trash", "share=s1", None, Some(bob.clone())))
        .unwrap();
    assert_eq!(
        resp.status,
        200,
        "trash body: {}",
        String::from_utf8_lossy(&resp.body)
    );
    let id2 = body_json(&resp)["entries"][0]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("no trash entry: {}", String::from_utf8_lossy(&resp.body)))
        .to_string();
    let abs_dest = root.join("absdest.txt");
    let resp = app
        .handle_http(&http_req(
            "POST",
            &format!("/trash/{id2}/restore"),
            "share=s1",
            Some(json!({"dest": abs_dest.to_string_lossy()})),
            Some(bob.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 400);
    // Editor with dest outside scope root -> forbidden.
    let resp = app
        .handle_http(&http_req(
            "POST",
            &format!("/trash/{id2}/restore"),
            "share=s1",
            Some(json!({"dest": "/etc/passwd"})),
            Some(bob.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 403);

    // Viewer purge denied; editor purge succeeds; unknown purge denied/404.
    let resp = app
        .handle_http(&http_req(
            "DELETE",
            &format!("/trash/{id2}"),
            "share=s1",
            None,
            Some(vic.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 403);
    let resp = app
        .handle_http(&http_req(
            "DELETE",
            "/trash/missing-id",
            "share=s1",
            None,
            Some(bob.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 403);
    let resp = app
        .handle_http(&http_req(
            "DELETE",
            &format!("/trash/{id2}"),
            "share=s1",
            None,
            Some(bob.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
    let resp = app
        .handle_http(&http_req(
            "DELETE",
            "/trash/missing-id",
            "share=s1",
            None,
            Some(owner.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 404);

    // Empty / purge-expired gates: editor forbidden, owner allowed.
    let resp = app
        .handle_http(&http_req(
            "DELETE",
            "/trash",
            "share=s1",
            None,
            Some(bob.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 403);
    let resp = app
        .handle_http(&http_req(
            "POST",
            "/trash/purge-expired",
            "share=s1",
            None,
            Some(bob),
        ))
        .unwrap();
    assert_eq!(resp.status, 403);
    let resp = app
        .handle_http(&http_req(
            "DELETE",
            "/trash",
            "share=s1",
            None,
            Some(owner.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
    let resp = app
        .handle_http(&http_req(
            "POST",
            "/trash/purge-expired",
            "share=s1",
            None,
            Some(owner),
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
}

// ---- shares-mode handler ACL branches ----

#[test]
fn shares_mode_handler_acl_and_filtering_branches() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path().to_path_buf();
    write_file(&root.join("a.txt"), b"aaa");
    write_file(&root.join("visible-hit.txt"), b"v");
    write_file(&root.join("secret/hit.txt"), b"secret");
    let cfg = cfg_one_share(
        &root,
        vec![
            grant("s1", "user", "bob", "viewer", ""),
            grant("s1", "user", "bob", "none", "secret"),
            grant("s1", "user", "eve", "editor", ""),
            grant("s1", "user", "eve", "viewer", "restricted"),
        ],
    );
    let app = make_app(&root, cfg);
    let bob = user_ctx("bob", &["user"]);
    let eve = user_ctx("eve", &["user"]);
    let dave = user_ctx("dave", &["user"]);

    // Root directory download in shares mode filters none paths.
    let resp = app.handle_download(&direct(
        "GET",
        "share=s1&path=/",
        None,
        Some(bob.clone()),
    ));
    assert_eq!(resp.status, 200);
    let names = zip_names(&resp.body);
    assert!(names.iter().any(|n| n == "a.txt"));
    assert!(!names.iter().any(|n| n.contains("secret")));

    // ls restricted path -> 403.
    assert_eq!(
        app.handle_ls(&direct("GET", "share=s1&path=secret", None, Some(bob.clone())))
            .status,
        403
    );
    // preview/read/detect/thumb on none path -> 403.
    assert_eq!(
        app.handle_preview(&direct(
            "GET",
            "share=s1&path=secret/hit.txt",
            None,
            Some(bob.clone())
        ))
        .status,
        403
    );
    assert_eq!(
        app.handle_read(&direct(
            "GET",
            "share=s1&path=secret/hit.txt",
            None,
            Some(bob.clone())
        ))
        .status,
        403
    );
    assert_eq!(
        app.handle_detect(&direct(
            "GET",
            "share=s1&path=secret/hit.txt",
            None,
            Some(bob.clone())
        ))
        .status,
        403
    );
    assert_eq!(
        app.handle_thumb(&direct(
            "GET",
            "share=s1&path=secret/hit.txt",
            None,
            Some(bob.clone())
        ))
        .status,
        403
    );
    // search on restricted base -> 403; filtering results from root.
    assert_eq!(
        app.handle_search(&direct("GET", "share=s1&path=secret&q=hit", None, Some(bob.clone())))
            .status,
        403
    );
    let resp = app.handle_search(&direct("GET", "share=s1&q=hit", None, Some(bob.clone())));
    assert_eq!(resp.status, 200);
    let results = body_json(&resp)["results"].as_array().unwrap().clone();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["name"], "visible-hit.txt");
    // outsider root search -> 403.
    assert_eq!(
        app.handle_search(&direct("GET", "share=s1&q=a", None, Some(dave)))
            .status,
        403
    );

    // copy to a viewer-only destination -> 403.
    assert_eq!(
        app.handle_copy(&direct(
            "POST",
            "share=s1",
            Some(json!({"from": "a.txt", "to": "restricted/copy.txt"})),
            Some(eve.clone())
        ))
        .status,
        403
    );
    assert!(!root.join("restricted/copy.txt").exists());
    // batch copy preflight to viewer-only destination -> 403, no partial.
    assert_eq!(
        app.handle_batch_copy(&direct(
            "POST",
            "share=s1",
            Some(json!({"copies": [{"from": "a.txt", "to": "restricted/copy2.txt"}]})),
            Some(eve.clone())
        ))
        .status,
        403
    );
    assert!(!root.join("restricted/copy2.txt").exists());
    // batch delete viewer -> 403.
    assert_eq!(
        app.handle_batch_delete(
            &direct(
                "POST",
                "share=s1",
                Some(json!({"paths": ["a.txt"]})),
                Some(bob.clone())
            ),
            "bob"
        )
        .status,
        403
    );
    // download-zip preflight ACL: denied path 403, root path allowed then zip error 400.
    assert_eq!(
        app.handle_download_zip(&direct(
            "POST",
            "share=s1",
            Some(json!({"paths": ["secret/hit.txt"]})),
            Some(bob.clone())
        ))
        .status,
        403
    );
    let resp = app.handle_download_zip(&direct(
        "POST",
        "share=s1",
        Some(json!({"paths": ["/"]})),
        Some(bob.clone()),
    ));
    assert_eq!(resp.status, 400);

    // download-zip nonlegacy open failure when share root is a symlink.
    let symlink_root = tmp.path().join("symroot");
    std::os::unix::fs::symlink(&root, &symlink_root).unwrap();
    let cfg_sym = FrameworkConfig {
        shares: vec![share_def("s1", "Sym", &symlink_root, "admin")],
        ..Default::default()
    };
    let sym_app = make_app(&symlink_root, cfg_sym);
    let resp = sym_app
        .handle_download_zip(&direct(
            "POST",
            "share=s1",
            Some(json!({"paths": ["a.txt"]})),
            Some(admin()),
        ));
    assert_eq!(resp.status, 400);
}
