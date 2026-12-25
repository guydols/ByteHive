use bytehive_core::safefs::{read_marker, write_marker, MarkerState, ShareMarker};
use bytehive_core::shares::Role;
use bytehive_core::users::{AuthContext, AuthMethod};
use bytehive_core::{
    App, FrameworkConfig, GrantDef, HttpRequest, HttpResponse, ShareDef, SpacesConfig,
};
use bytehive_filebrowser::{hash_password, FileBrowserApp, Inner, PublicLink};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::Path;
use tempfile::TempDir;

fn user_ctx(username: &str, groups: &[&str]) -> AuthContext {
    AuthContext {
        username: username.into(),
        display_name: username.into(),
        groups: groups.iter().map(|g| g.to_string()).collect(),
        method: AuthMethod::Session,
    }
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

fn make_app(_root: &Path, cfg: FrameworkConfig) -> std::sync::Arc<FileBrowserApp> {
    let app = FileBrowserApp::new(&cfg);
    *app.inner.write() = Some(Inner {
        max_upload_bytes: 10 * 1024 * 1024,
        allow_delete: true,
    });
    app
}

fn req(
    method: &str,
    sub: &str,
    query: &str,
    body: Option<Value>,
    auth: Option<AuthContext>,
) -> HttpRequest {
    HttpRequest {
        method: method.into(),
        path: format!("/api/filebrowser{sub}"),
        query: query.into(),
        headers: HashMap::new(),
        body: body.map(|v| serde_json::to_vec(&v).unwrap()).unwrap_or_default(),
        auth,
    }
}

fn body_json(resp: &HttpResponse) -> Value {
    serde_json::from_slice(&resp.body).unwrap_or(Value::Null)
}

fn body_bytes(resp: HttpResponse) -> Vec<u8> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(resp.collect_body(256 * 1024 * 1024))
        .unwrap()
}

fn cfg_one_share(root: &Path, grants: Vec<GrantDef>) -> FrameworkConfig {
    FrameworkConfig {
        shares: vec![share_def("s1", "Docs", root, "owner")],
        grants,
        ..Default::default()
    }
}

#[test]
fn handler_acl_viewer_editor_admin_and_outsider() {
    let tmp = TempDir::new().unwrap();
    std::fs::write(tmp.path().join("f.txt"), b"hello").unwrap();
    let cfg = cfg_one_share(
        tmp.path(),
        vec![
            grant("s1", "user", "bob", "viewer", ""),
            grant("s1", "user", "eve", "editor", ""),
            grant("s1", "user", "admin", "none", ""),
        ],
    );
    let app = make_app(tmp.path(), cfg);

    let bob = user_ctx("bob", &["user"]);
    let eve = user_ctx("eve", &["user"]);
    let admin = user_ctx("admin", &["admin", "user"]);
    let owner = user_ctx("owner", &["user"]);
    let nobody = user_ctx("nobody", &["user"]);

    // Viewer reads are allowed.
    let resp = app
        .handle_http(&req("GET", "/ls", "share=s1", None, Some(bob.clone())))
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(body_json(&resp)["entries"].as_array().unwrap().len(), 1);
    let resp = app
        .handle_http(&req(
            "GET",
            "/download",
            "share=s1&path=f.txt",
            None,
            Some(bob.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(body_bytes(resp), b"hello");

    // Viewer mutations are 403 across handlers.
    let write = json!({"path": "f.txt", "content": "hacked"});
    for (method, sub, query, body) in [
        ("POST", "/write", "share=s1", Some(write)),
        ("POST", "/mkdir", "share=s1", Some(json!({"path": "newdir"}))),
        ("DELETE", "/delete", "share=s1&path=f.txt", None),
        (
            "POST",
            "/rename",
            "share=s1",
            Some(json!({"from": "f.txt", "to": "g.txt"})),
        ),
        (
            "POST",
            "/copy",
            "share=s1",
            Some(json!({"from": "f.txt", "to": "g.txt"})),
        ),
        ("POST", "/upload", "share=s1&name=up.txt", None),
        (
            "POST",
            "/share",
            "share=s1",
            Some(json!({"share": "s1", "prefix": "f.txt"})),
        ),
    ] {
        let resp = app
            .handle_http(&req(method, sub, query, body, Some(bob.clone())))
            .unwrap();
        assert_eq!(resp.status, 403, "{method} {sub} should be 403 for viewer");
    }
    assert_eq!(std::fs::read(tmp.path().join("f.txt")).unwrap(), b"hello");
    assert!(!tmp.path().join("newdir").exists());

    // Outsider is denied on read and write.
    let resp = app
        .handle_http(&req("GET", "/ls", "share=s1", None, Some(nobody.clone())))
        .unwrap();
    assert_eq!(resp.status, 403);
    let resp = app
        .handle_http(&req(
            "GET",
            "/download",
            "share=s1&path=f.txt",
            None,
            Some(nobody.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 403);

    // Editor can mutate.
    let resp = app
        .handle_http(&req(
            "POST",
            "/write",
            "share=s1",
            Some(json!({
                "path": "f.txt",
                "content": "by eve",
                "base_hash": bytehive_filebrowser::crypto::content_hash(b"hello")
            })),
            Some(eve.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(std::fs::read(tmp.path().join("f.txt")).unwrap(), b"by eve");
    let resp = app
        .handle_http(&req(
            "POST",
            "/mkdir",
            "share=s1",
            Some(json!({"path": "eve-dir"})),
            Some(eve.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
    assert!(tmp.path().join("eve-dir").is_dir());

    // Admin is uncuttable even with an explicit none grant.
    let resp = app
        .handle_http(&req(
            "POST",
            "/mkdir",
            "share=s1",
            Some(json!({"path": "admin-dir"})),
            Some(admin),
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
    // Owner is also editor.
    let resp = app
        .handle_http(&req(
            "POST",
            "/mkdir",
            "share=s1",
            Some(json!({"path": "owner-dir"})),
            Some(owner),
        ))
        .unwrap();
    assert_eq!(resp.status, 200);

    // Share query can be the share name too.
    let resp = app
        .handle_http(&req(
            "GET",
            "/ls",
            "share=Docs",
            None,
            Some(eve),
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
}

#[test]
fn dir_mutation_with_descendant_below_editor_is_409_no_partial() {
    let tmp = TempDir::new().unwrap();
    std::fs::create_dir_all(tmp.path().join("dir/secret")).unwrap();
    std::fs::write(tmp.path().join("dir/top.txt"), b"top").unwrap();
    std::fs::write(tmp.path().join("dir/secret/hidden.txt"), b"hidden").unwrap();
    let cfg = cfg_one_share(
        tmp.path(),
        vec![
            grant("s1", "user", "eve", "editor", ""),
            grant("s1", "user", "eve", "viewer", "dir/secret"),
            grant("s1", "user", "bob", "viewer", ""),
        ],
    );
    let app = make_app(tmp.path(), cfg);
    let eve = user_ctx("eve", &["user"]);
    let bob = user_ctx("bob", &["user"]);

    // Single delete of a directory with a <editor descendant.
    let resp = app
        .handle_http(&req(
            "DELETE",
            "/delete",
            "share=s1&path=dir",
            None,
            Some(eve.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 409);
    assert!(tmp.path().join("dir/secret/hidden.txt").exists());

    // Rename and copy of such a directory also 409.
    let resp = app
        .handle_http(&req(
            "POST",
            "/rename",
            "share=s1",
            Some(json!({"from": "dir", "to": "dir2"})),
            Some(eve.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 409);
    assert!(tmp.path().join("dir").is_dir());
    let resp = app
        .handle_http(&req(
            "POST",
            "/copy",
            "share=s1",
            Some(json!({"from": "dir", "to": "dir3"})),
            Some(eve.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 409);
    assert!(!tmp.path().join("dir3").exists());

    // Batch delete is atomic: a mix with a bad dir rejects all paths.
    let resp = app
        .handle_http(&req(
            "POST",
            "/batch-delete",
            "share=s1",
            Some(json!({"paths": ["dir", "dir/top.txt"]})),
            Some(eve.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 409);
    assert!(tmp.path().join("dir/top.txt").exists());
    assert!(tmp.path().join("dir/secret/hidden.txt").exists());

    // Batch copy preflights and copies nothing.
    let resp = app
        .handle_http(&req(
            "POST",
            "/batch-copy",
            "share=s1",
            Some(json!({"copies": [{"from": "dir", "to": "dir4"}, {"from": "dir/top.txt", "to": "top2.txt"}]})),
            Some(eve.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 409);
    assert!(!tmp.path().join("dir4").exists());
    assert!(!tmp.path().join("top2.txt").exists());

    // A file outside the restricted prefix is editable/deletable.
    let resp = app
        .handle_http(&req(
            "DELETE",
            "/delete",
            "share=s1&path=dir/top.txt",
            None,
            Some(eve),
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
    assert!(!tmp.path().join("dir/top.txt").exists());

    // Viewer gets 403 (not 409) for the directory.
    let resp = app
        .handle_http(&req(
            "DELETE",
            "/delete",
            "share=s1&path=dir",
            None,
            Some(bob),
        ))
        .unwrap();
    assert_eq!(resp.status, 403);
    assert!(tmp.path().join("dir").exists());
}

#[test]
fn link_creation_requires_share_prefix_and_editor() {
    let tmp = TempDir::new().unwrap();
    std::fs::write(tmp.path().join("f.txt"), b"content").unwrap();
    let cfg = cfg_one_share(
        tmp.path(),
        vec![
            grant("s1", "user", "bob", "viewer", ""),
            grant("s1", "user", "eve", "editor", ""),
        ],
    );
    let app = make_app(tmp.path(), cfg);
    let eve = user_ctx("eve", &["user"]);
    let bob = user_ctx("bob", &["user"]);

    // Missing share / prefix rejected in shares mode.
    let resp = app
        .handle_http(&req(
            "POST",
            "/share",
            "",
            Some(json!({"prefix": "f.txt"})),
            Some(eve.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 400);
    let resp = app
        .handle_http(&req(
            "POST",
            "/share",
            "",
            Some(json!({"share": "s1", "path": "f.txt"})),
            Some(eve.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 400);

    // Viewer cannot create a link.
    let resp = app
        .handle_http(&req(
            "POST",
            "/share",
            "",
            Some(json!({"share": "s1", "prefix": "f.txt"})),
            Some(bob),
        ))
        .unwrap();
    assert_eq!(resp.status, 403);

    // Editor creates a link with share_id/prefix.
    let resp = app
        .handle_http(&req(
            "POST",
            "/share",
            "",
            Some(json!({"share": "s1", "prefix": "f.txt"})),
            Some(eve.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
    let j = body_json(&resp);
    let token = j["token"].as_str().unwrap().to_string();
    assert_eq!(j["share"]["share_id"], "s1");
    assert_eq!(j["share"]["prefix"], "f.txt");
    let link = app.shares.read().get(&token).cloned().unwrap();
    assert_eq!(link.share_id, "s1");
    assert_eq!(link.prefix, "f.txt");

    // Public access works.
    let resp = app
        .handle_http(&req("GET", &format!("/s/{token}"), "", None, None))
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(body_bytes(resp), b"content");

    // Revoking the creator's editor grant makes the link 404 on revalidation.
    app.share_store
        .read()
        .add_grant("s1", "user", "eve", Role::None, "f.txt")
        .unwrap();
    let resp = app
        .handle_http(&req("GET", &format!("/s/{token}"), "", None, None))
        .unwrap();
    assert_eq!(resp.status, 404);
    let _ = link;
}

#[test]
fn link_password_argon2_and_rate_limit_per_token() {
    let tmp = TempDir::new().unwrap();
    std::fs::write(tmp.path().join("f.txt"), b"secret").unwrap();
    let cfg = cfg_one_share(tmp.path(), vec![grant("s1", "user", "eve", "editor", "")]);
    let app = make_app(tmp.path(), cfg);
    let eve = user_ctx("eve", &["user"]);

    let make = |password: &str| {
        let resp = app
            .handle_http(&req(
                "POST",
                "/share",
                "",
                Some(json!({"share": "s1", "prefix": "f.txt", "password": password})),
                Some(eve.clone()),
            ))
            .unwrap();
        assert_eq!(resp.status, 200);
        body_json(&resp)["token"].as_str().unwrap().to_string()
    };
    let t1 = make("pw123");
    let t2 = make("pw123");
    let link = app.shares.read().get(&t1).cloned().unwrap();
    let hash = link.password_hash.clone().unwrap();
    assert!(hash.starts_with("$argon2id$"), "hash: {hash}");
    assert!(link.check_password("pw123"));
    assert!(!link.check_password("wrong"));

    // One wrong attempt then correct succeeds and clears the counter.
    let wrong = req(
        "POST",
        &format!("/s/{t1}"),
        "",
        Some(json!({"password": "wrong"})),
        None,
    );
    let ok = req(
        "POST",
        &format!("/s/{t1}"),
        "",
        Some(json!({"password": "pw123"})),
        None,
    );
    let resp = app.handle_http(&wrong).unwrap();
    assert!(resp.content_type.contains("text/html"));
    let resp = app.handle_http(&ok).unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(body_bytes(resp), b"secret");

    // Five failures trip the limiter for this token only.
    for _ in 0..5 {
        let resp = app.handle_http(&wrong).unwrap();
        assert!(resp.content_type.contains("text/html"));
    }
    let resp = app.handle_http(&ok).unwrap();
    assert_eq!(resp.status, 429, "correct password must be blocked after limit");

    // A different token is unaffected.
    let ok2 = req(
        "POST",
        &format!("/s/{t2}"),
        "",
        Some(json!({"password": "pw123"})),
        None,
    );
    let resp = app.handle_http(&ok2).unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(body_bytes(resp), b"secret");
}

#[test]
fn spaces_and_grants_http_api_admin_and_owner_gates() {
    let tmp = TempDir::new().unwrap();
    let base = tmp.path().join("base");
    std::fs::create_dir_all(&base).unwrap();
    let root = tmp.path().join("root");
    std::fs::create_dir_all(&root).unwrap();
    let cfg = FrameworkConfig {
        spaces: SpacesConfig {
            base_dirs: vec![base.to_string_lossy().into_owned()],
        },
        ..Default::default()
    };
    let app = make_app(&root, cfg);
    let admin = user_ctx("admin", &["admin", "user"]);
    let alice = user_ctx("alice", &["user"]);
    let bob = user_ctx("bob", &["user"]);

    // Non-admin POST /spaces -> 403.
    let resp = app
        .handle_http(&req(
            "POST",
            "/spaces",
            "",
            Some(json!({"name": "Docs", "path": base.join("docs")})),
            Some(alice.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 403);
    assert!(app.share_store().shares().is_empty());

    // Admin creates a share.
    let resp = app
        .handle_http(&req(
            "POST",
            "/spaces",
            "",
            Some(json!({"name": "Docs", "path": base.join("docs")})),
            Some(admin.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200, "body: {}", String::from_utf8_lossy(&resp.body));
    let j = body_json(&resp);
    let share_id = j["share"]["id"].as_str().unwrap().to_string();
    assert_eq!(j["share"]["owner"], "admin");
    assert!(base.join("docs").is_dir());
    assert!(read_marker(&base.join("docs")).unwrap().is_some());

    // Duplicate case-insensitive name -> 409.
    let resp = app
        .handle_http(&req(
            "POST",
            "/spaces",
            "",
            Some(json!({"name": "docs", "path": base.join("docs2")})),
            Some(admin.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 409);

    // Adopt existing marker id via POST /spaces.
    let adopt_path = base.join("adopted");
    std::fs::create_dir_all(&adopt_path).unwrap();
    write_marker(
        &adopt_path,
        &ShareMarker {
            share_id: "adopt-1".into(),
            state: MarkerState::Binding,
        },
    )
    .unwrap();
    let resp = app
        .handle_http(&req(
            "POST",
            "/spaces",
            "",
            Some(json!({"name": "Adopted", "path": adopt_path, "adopt_id": "adopt-1"})),
            Some(admin.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200, "body: {}", String::from_utf8_lossy(&resp.body));
    assert_eq!(body_json(&resp)["share"]["id"], "adopt-1");
    assert_eq!(read_marker(&adopt_path).unwrap().unwrap().state, MarkerState::Bound);

    // Admin grants alice viewer on the Docs share.
    let resp = app
        .handle_http(&req(
            "POST",
            "/space-grants",
            "",
            Some(json!({
                "share_id": share_id,
                "principal_type": "user",
                "principal": "alice",
                "role": "viewer",
                "prefix": "sub/"
            })),
            Some(admin.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200, "body: {}", String::from_utf8_lossy(&resp.body));
    assert_eq!(body_json(&resp)["grant"]["prefix"], "sub");

    // Bob (not editor) cannot re-share / list grants.
    let resp = app
        .handle_http(&req("GET", "/space-grants", &format!("share_id={share_id}"), None, Some(bob.clone())))
        .unwrap();
    assert_eq!(resp.status, 403);
    let resp = app
        .handle_http(&req(
            "POST",
            "/space-grants",
            "",
            Some(json!({
                "share_id": share_id,
                "principal_type": "user",
                "principal": "bob",
                "role": "viewer",
                "prefix": ""
            })),
            Some(bob.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 403);

    // Admin can list grants.
    let resp = app
        .handle_http(&req("GET", "/space-grants", &format!("share_id={share_id}"), None, Some(admin.clone())))
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(body_json(&resp)["grants"].as_array().unwrap().len(), 1);

    // GET /spaces-defs: admin sees all with editor; alice sees granted share+regions.
    let resp = app
        .handle_http(&req("GET", "/spaces-defs", "", None, Some(admin.clone())))
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(body_json(&resp)["shares"].as_array().unwrap().len(), 2);
    let resp = app
        .handle_http(&req("GET", "/spaces-defs", "", None, Some(alice.clone())))
        .unwrap();
    assert_eq!(resp.status, 200);
    let j = body_json(&resp);
    let shares = j["shares"].as_array().unwrap();
    assert_eq!(shares.len(), 1);
    assert_eq!(shares[0]["id"], share_id);
    assert_eq!(shares[0]["regions"][0]["prefix"], "sub");
    assert_eq!(shares[0]["regions"][0]["role"], "viewer");
    // Outsider sees nothing.
    let resp = app
        .handle_http(&req("GET", "/spaces-defs", "", None, Some(bob.clone())))
        .unwrap();
    assert_eq!(resp.status, 200);
    assert!(body_json(&resp)["shares"].as_array().unwrap().is_empty());

    // DELETE grant: alice (viewer) 403, admin 200.
    let del_q = format!(
        "share_id={share_id}&principal_type=user&principal=alice&prefix=sub/"
    );
    let resp = app
        .handle_http(&req("DELETE", "/space-grants", &del_q, None, Some(alice.clone())))
        .unwrap();
    assert_eq!(resp.status, 403);
    let resp = app
        .handle_http(&req("DELETE", "/space-grants", &del_q, None, Some(admin.clone())))
        .unwrap();
    assert_eq!(resp.status, 200);
    // Duplicate/not found again -> 404.
    let resp = app
        .handle_http(&req("DELETE", "/space-grants", &del_q, None, Some(admin.clone())))
        .unwrap();
    assert_eq!(resp.status, 404);
}

#[test]
fn share_owner_non_admin_can_manage_grants_but_editor_cannot() {
    let tmp = TempDir::new().unwrap();
    let share_path = tmp.path().join("owned");
    std::fs::create_dir_all(&share_path).unwrap();
    let cfg = cfg_one_share(
        &share_path,
        vec![grant("s1", "user", "ed", "editor", "")],
    );
    let app = make_app(&share_path, cfg);
    // Share owner in config is "owner".
    let owner = user_ctx("owner", &["user"]);
    let editor = user_ctx("ed", &["user"]);

    // Editor cannot re-share or list grants.
    let resp = app
        .handle_http(&req(
            "POST",
            "/space-grants",
            "",
            Some(json!({
                "share_id": "s1",
                "principal_type": "user",
                "principal": "friend",
                "role": "viewer",
                "prefix": ""
            })),
            Some(editor.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 403);
    let resp = app
        .handle_http(&req("GET", "/space-grants", "share_id=s1", None, Some(editor)))
        .unwrap();
    assert_eq!(resp.status, 403);

    // Non-admin owner can add/list/remove grants.
    let resp = app
        .handle_http(&req(
            "POST",
            "/space-grants",
            "",
            Some(json!({
                "share_id": "s1",
                "principal_type": "group",
                "principal": "family",
                "role": "viewer",
                "prefix": ""
            })),
            Some(owner.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
    let resp = app
        .handle_http(&req("GET", "/space-grants", "share_id=s1", None, Some(owner.clone())))
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(body_json(&resp)["grants"].as_array().unwrap().len(), 2);
    let resp = app
        .handle_http(&req(
            "DELETE",
            "/space-grants",
            "share_id=s1&principal_type=group&principal=family&prefix=",
            None,
            Some(owner),
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
}

#[test]
fn zip_downloads_skip_none_paths_for_viewers() {
    let tmp = TempDir::new().unwrap();
    std::fs::create_dir_all(tmp.path().join("dir/secret")).unwrap();
    std::fs::write(tmp.path().join("dir/visible.txt"), b"visible").unwrap();
    std::fs::write(tmp.path().join("dir/secret/hidden.txt"), b"hidden").unwrap();
    let cfg = cfg_one_share(
        tmp.path(),
        vec![
            grant("s1", "user", "bob", "viewer", ""),
            grant("s1", "user", "bob", "none", "dir/secret"),
        ],
    );
    let app = make_app(tmp.path(), cfg);
    let bob = user_ctx("bob", &["user"]);

    let zip_names = |body: &[u8]| -> Vec<String> {
        let mut ar = zip::ZipArchive::new(std::io::Cursor::new(body.to_vec())).unwrap();
        (0..ar.len())
            .map(|i| ar.by_index(i).unwrap().name().to_string())
            .collect()
    };

    // Directory download zip.
    let resp = app
        .handle_http(&req(
            "GET",
            "/download",
            "share=s1&path=dir",
            None,
            Some(bob.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
    let names = zip_names(&body_bytes(resp));
    assert!(names.iter().any(|n| n == "visible.txt"), "names: {names:?}");
    assert!(
        !names.iter().any(|n| n.contains("secret") || n.contains("hidden")),
        "zip leaked none path: {names:?}"
    );

    // Multi-path zip.
    let resp = app
        .handle_http(&req(
            "POST",
            "/download-zip",
            "share=s1",
            Some(json!({"paths": ["dir"]})),
            Some(bob.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
    let names = zip_names(&body_bytes(resp));
    assert!(
        names.iter().any(|n| n == "dir/visible.txt"),
        "names: {names:?}"
    );
    assert!(
        !names.iter().any(|n| n.contains("secret") || n.contains("hidden")),
        "zip-paths leaked none path: {names:?}"
    );

    // Listing skips none entries too.
    let resp = app
        .handle_http(&req(
            "GET",
            "/ls",
            "share=s1&path=dir",
            None,
            Some(bob),
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
    let entries = body_json(&resp)["entries"].as_array().unwrap().clone();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["name"], "visible.txt");
}

#[test]
fn web_taxonomy_403_viewer_409_partial_404_link_and_hidden_internal_dir() {
    let tmp = TempDir::new().unwrap();
    std::fs::create_dir_all(tmp.path().join("dir/sub")).unwrap();
    std::fs::create_dir_all(tmp.path().join(".bh_filesync")).unwrap();
    std::fs::write(tmp.path().join("dir/top.txt"), b"top").unwrap();
    std::fs::write(tmp.path().join("dir/sub/hidden.txt"), b"hidden").unwrap();
    std::fs::write(tmp.path().join("root.txt"), b"root").unwrap();
    std::fs::write(tmp.path().join(".bh_filesync/secret.txt"), b"secret").unwrap();
    let cfg = cfg_one_share(
        tmp.path(),
        vec![
            grant("s1", "user", "bob", "viewer", ""),
            grant("s1", "user", "eve", "editor", ""),
            grant("s1", "user", "eve", "viewer", "dir/sub"),
        ],
    );
    let app = make_app(tmp.path(), cfg);
    let bob = user_ctx("bob", &["user"]);
    let eve = user_ctx("eve", &["user"]);
    let owner = user_ctx("owner", &["user"]);

    // 403: viewer mutations are denied (no grant change, file untouched).
    let resp = app
        .handle_http(&req(
            "POST",
            "/write",
            "share=s1",
            Some(json!({"path": "root.txt", "content": "nope"})),
            Some(bob.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 403);
    assert_eq!(std::fs::read(tmp.path().join("root.txt")).unwrap(), b"root");

    // 409: directory mutation with a <editor descendant is atomic no-partial.
    let resp = app
        .handle_http(&req(
            "DELETE",
            "/delete",
            "share=s1&path=dir",
            None,
            Some(eve.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 409);
    assert!(tmp.path().join("dir/sub/hidden.txt").exists());

    // 404: link creator revalidation failure (editor grant removed at target).
    let resp = app
        .handle_http(&req(
            "POST",
            "/share",
            "",
            Some(json!({"share": "s1", "prefix": "root.txt"})),
            Some(eve.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
    let token = body_json(&resp)["token"].as_str().unwrap().to_string();
    app.share_store
        .read()
        .add_grant("s1", "user", "eve", Role::None, "root.txt")
        .unwrap();
    let resp = app
        .handle_http(&req("GET", &format!("/s/{token}"), "", None, None))
        .unwrap();
    assert_eq!(resp.status, 404);

    // 403: viewer trash restore is denied; viewers also don't see trash entries.
    let resp = app
        .handle_http(&req(
            "DELETE",
            "/delete",
            "share=s1&path=root.txt",
            None,
            Some(owner.clone()),
        ))
        .unwrap();
    assert_eq!(resp.status, 200);
    let resp = app
        .handle_http(&req("GET", "/trash", "share=s1", None, Some(bob.clone())))
        .unwrap();
    assert_eq!(resp.status, 200);
    assert!(body_json(&resp)["entries"].as_array().unwrap().is_empty());
    let resp = app
        .handle_http(&req("GET", "/trash", "share=s1", None, Some(owner.clone())))
        .unwrap();
    assert_eq!(resp.status, 200);
    let id = body_json(&resp)["entries"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let resp = app
        .handle_http(&req(
            "POST",
            &format!("/trash/{id}/restore"),
            "share=s1",
            Some(json!({})),
            Some(bob),
        ))
        .unwrap();
    assert_eq!(resp.status, 403);
    assert!(!tmp.path().join("root.txt").exists());

    // Internal sync dir is hidden from listings and rejected as a path.
    let resp = app
        .handle_http(&req("GET", "/ls", "share=s1", None, Some(owner.clone())))
        .unwrap();
    assert_eq!(resp.status, 200);
    let entries = body_json(&resp)["entries"].as_array().unwrap().clone();
    assert!(entries.iter().all(|e| e["name"] != ".bh_filesync"));
    let resp = app
        .handle_http(&req(
            "GET",
            "/read",
            "share=s1&path=.bh_filesync/secret.txt",
            None,
            Some(owner),
        ))
        .unwrap();
    assert!(resp.status == 400 || resp.status == 404);
    assert_ne!(resp.body, b"secret");
}

#[test]
fn public_link_serde_defaults_and_password_check() {
    let json = json!({
        "token": "t",
        "path": "a.txt",
        "is_dir": false,
        "name": "a.txt",
        "password_protected": false,
        "expires_ms": null,
        "created_by": "alice",
        "created_ms": 1,
        "download_count": 0
    });
    let link: PublicLink = serde_json::from_value(json).unwrap();
    assert_eq!(link.share_id, "");
    assert_eq!(link.prefix, "");
    assert!(link.check_password("anything"));
}

fn insert_password_link(app: &FileBrowserApp, token: &str, path: &str, password: &str) {
    app.shares.write().insert(
        token.into(),
        PublicLink {
            token: token.into(),
            share_id: "s1".into(),
            prefix: String::new(),
            path: path.into(),
            is_dir: false,
            name: path.into(),
            password_protected: true,
            password_hash: Some(hash_password(password)),
            expires_ms: None,
            created_by: "owner".into(),
            created_user_id: String::new(),
            created_ms: bytehive_filebrowser::now_ms(),
            download_count: 0,
        },
    );
}

fn password_post(app: &FileBrowserApp, token: &str, password: &str, ip: &str) -> HttpResponse {
    let mut r = req(
        "POST",
        &format!("/s/{token}"),
        "",
        Some(json!({"password": password})),
        None,
    );
    r.headers
        .insert(bytehive_core::http::CLIENT_IP_HEADER.into(), ip.into());
    app.handle_http(&r).unwrap()
}

#[test]
fn search_acl_filters_before_limit_and_reports_truncation() {
    let tmp = TempDir::new().unwrap();
    let root = tmp.path();
    std::fs::write(root.join("000_hidden.txt"), b"hidden").unwrap();
    std::fs::write(root.join("zzz_allowed.txt"), b"a").unwrap();
    std::fs::write(root.join("zzz_allowed2.txt"), b"b").unwrap();
    let cfg = cfg_one_share(
        root,
        vec![
            grant("s1", "user", "bob", "viewer", ""),
            grant("s1", "user", "bob", "none", "000_hidden.txt"),
        ],
    );
    let app = make_app(root, cfg);
    let bob = user_ctx("bob", &["user"]);
    let search = |query: &str| -> Value {
        let resp = app
            .handle_http(&req("GET", "/search", query, None, Some(bob.clone())))
            .unwrap();
        assert_eq!(resp.status, 200);
        body_json(&resp)
    };

    // Hidden match sorts before allowed matches but must not consume quota.
    let j = search("share=s1&q=txt&max_results=1");
    let results = j["results"].as_array().unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["name"], "zzz_allowed.txt");
    assert_eq!(j["truncated"], true, "second allowed match remains");
    assert!(!results
        .iter()
        .any(|r| r["name"].as_str().unwrap().contains("hidden")));

    // With room for both allowed matches, an extra hidden match does not
    // mark the result as truncated.
    let j = search("share=s1&q=txt&max_results=2");
    let results = j["results"].as_array().unwrap();
    assert_eq!(results.len(), 2);
    assert!(results.iter().all(|r| !r["name"]
        .as_str()
        .unwrap()
        .contains("hidden")));
    assert_eq!(j["truncated"], false);

    // max_results=0 returns no results but reports whether an allowed match
    // exists.
    let j = search("share=s1&q=txt&max_results=0");
    assert!(j["results"].as_array().unwrap().is_empty());
    assert_eq!(j["truncated"], true);

    let j = search("share=s1&q=hidden&max_results=0");
    assert!(j["results"].as_array().unwrap().is_empty());
    assert_eq!(j["truncated"], false);
}

#[test]
fn link_password_limit_keys_token_and_ip_and_clears_on_success() {
    let tmp = TempDir::new().unwrap();
    std::fs::write(tmp.path().join("f.txt"), b"secret").unwrap();
    let cfg = cfg_one_share(tmp.path(), vec![grant("s1", "user", "eve", "editor", "")]);
    let app = make_app(tmp.path(), cfg);
    insert_password_link(&app, "t1", "f.txt", "pw123");
    insert_password_link(&app, "t2", "f.txt", "pw123");
    insert_password_link(&app, "t3", "f.txt", "pw123");

    for i in 0..5 {
        let resp = password_post(&app, "t1", "wrong", "1.1.1.1");
        assert_eq!(resp.status, 200, "attempt {i}");
        assert!(resp.content_type.contains("text/html"));
        assert!(String::from_utf8_lossy(&resp.body).contains("Incorrect password"));
    }
    // Sixth attempt from the same token+IP is blocked even with the correct
    // password.
    assert_eq!(password_post(&app, "t1", "pw123", "1.1.1.1").status, 429);

    // Same token from another IP is a separate bucket.
    let resp = password_post(&app, "t1", "pw123", "2.2.2.2");
    assert_eq!(resp.status, 200);
    assert_eq!(body_bytes(resp), b"secret");

    // Same IP on another token is a separate bucket.
    let resp = password_post(&app, "t2", "pw123", "1.1.1.1");
    assert_eq!(resp.status, 200);
    assert_eq!(body_bytes(resp), b"secret");

    // Successful authentication clears that token+IP bucket.
    for _ in 0..4 {
        assert_eq!(password_post(&app, "t3", "wrong", "3.3.3.3").status, 200);
    }
    let resp = password_post(&app, "t3", "pw123", "3.3.3.3");
    assert_eq!(resp.status, 200);
    assert_eq!(body_bytes(resp), b"secret");
    let resp = password_post(&app, "t3", "pw123", "3.3.3.3");
    assert_eq!(resp.status, 200, "success must clear the attempt bucket");
    assert_eq!(body_bytes(resp), b"secret");
}

#[test]
fn link_password_parallel_attempts_are_atomic() {
    let tmp = TempDir::new().unwrap();
    std::fs::write(tmp.path().join("f.txt"), b"secret").unwrap();
    let cfg = cfg_one_share(tmp.path(), vec![grant("s1", "user", "eve", "editor", "")]);
    let app = make_app(tmp.path(), cfg);
    insert_password_link(&app, "t4", "f.txt", "pw123");

    let statuses = std::thread::scope(|scope| {
        let handles: Vec<_> = (0..6)
            .map(|_| {
                let app = std::sync::Arc::clone(&app);
                scope.spawn(move || {
                    let mut r = req(
                        "POST",
                        "/s/t4",
                        "",
                        Some(json!({"password": "wrong"})),
                        None,
                    );
                    r.headers
                        .insert(bytehive_core::http::CLIENT_IP_HEADER.into(), "9.9.9.9".into());
                    app.handle_http(&r).unwrap().status
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect::<Vec<_>>()
    });
    let ok = statuses.iter().filter(|s| **s == 200).count();
    let limited = statuses.iter().filter(|s| **s == 429).count();
    assert_eq!(
        (ok, limited),
        (5, 1),
        "exactly five attempts may pass atomically; statuses={statuses:?}"
    );
}

#[test]
fn legacy_prefix_path_mismatch_requires_read_on_both() {
    let tmp = TempDir::new().unwrap();
    std::fs::write(tmp.path().join("public.txt"), b"public body").unwrap();
    std::fs::write(tmp.path().join("secret.txt"), b"TOP_SECRET_BODY").unwrap();
    let cfg = cfg_one_share(
        tmp.path(),
        vec![
            grant("s1", "user", "bob", "viewer", ""),
            grant("s1", "user", "bob", "none", "secret.txt"),
        ],
    );
    let app = make_app(tmp.path(), cfg);
    let bob = user_ctx("bob", &["user"]);
    let insert = |token: &str, prefix: &str, path: &str| {
        app.shares.write().insert(
            token.into(),
            PublicLink {
                token: token.into(),
                share_id: "s1".into(),
                prefix: prefix.into(),
                path: path.into(),
                is_dir: false,
                name: path.into(),
                password_protected: false,
                password_hash: None,
                expires_ms: None,
                created_by: "bob".into(),
                created_user_id: String::new(),
                created_ms: bytehive_filebrowser::now_ms(),
                download_count: 0,
            },
        );
    };

    // Prefix readable, served path denied -> must fail closed.
    insert("mismatch_path", "public.txt", "secret.txt");
    let resp = app
        .handle_http(&req("GET", "/s/mismatch_path", "", None, None))
        .unwrap();
    assert_eq!(resp.status, 404);
    assert!(!String::from_utf8_lossy(&resp.body).contains("TOP_SECRET_BODY"));

    // Served path readable, prefix denied -> must fail closed too.
    insert("mismatch_prefix", "secret.txt", "public.txt");
    let resp = app
        .handle_http(&req("GET", "/s/mismatch_prefix", "", None, None))
        .unwrap();
    assert_eq!(resp.status, 404);
    assert!(!String::from_utf8_lossy(&resp.body).contains("public body"));

    // Both readable -> allowed.
    insert("both_readable", "public.txt", "public.txt");
    let resp = app
        .handle_http(&req("GET", "/s/both_readable", "", None, None))
        .unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(body_bytes(resp), b"public body");

    // Listing applies the same both-path check.
    let resp = app
        .handle_http(&req("GET", "/shares", "", None, Some(bob)))
        .unwrap();
    assert_eq!(resp.status, 200);
    let shares = body_json(&resp)["shares"].as_array().unwrap().clone();
    let tokens: Vec<&str> = shares
        .iter()
        .map(|s| s["token"].as_str().unwrap())
        .collect();
    assert!(tokens.contains(&"both_readable"), "tokens: {tokens:?}");
    assert!(!tokens.contains(&"mismatch_path"), "tokens: {tokens:?}");
    assert!(!tokens.contains(&"mismatch_prefix"), "tokens: {tokens:?}");
}

#[test]
fn zip_pre_scan_ignores_hidden_huge_and_many_files_public_share() {
    use bytehive_filebrowser::fs_util::MAX_ZIP_UNCOMPRESSED_BYTES;
    use std::fs::File;

    let tmp = TempDir::new().unwrap();
    std::fs::create_dir_all(tmp.path().join("dir/secret/many")).unwrap();
    std::fs::write(tmp.path().join("dir/visible.txt"), b"visible").unwrap();
    let huge = File::create(tmp.path().join("dir/secret/huge.bin")).unwrap();
    huge.set_len(MAX_ZIP_UNCOMPRESSED_BYTES + 1).unwrap();
    let many_count = bytehive_filebrowser::fs_util::MAX_ZIP_FILE_COUNT + 1;
    for i in 0..many_count {
        File::create(tmp.path().join(format!("dir/secret/many/f{i}"))).unwrap();
    }
    let cfg = cfg_one_share(
        tmp.path(),
        vec![
            grant("s1", "user", "bob", "viewer", ""),
            grant("s1", "user", "bob", "none", "dir/secret"),
        ],
    );
    let app = make_app(tmp.path(), cfg);
    let bob = user_ctx("bob", &["user"]);
    app.shares.write().insert(
        "bobdir".into(),
        PublicLink {
            token: "bobdir".into(),
            share_id: "s1".into(),
            prefix: "dir".into(),
            path: "dir".into(),
            is_dir: true,
            name: "dir".into(),
            password_protected: false,
            password_hash: None,
            expires_ms: None,
            created_by: "bob".into(),
            created_user_id: String::new(),
            created_ms: bytehive_filebrowser::now_ms(),
            download_count: 0,
        },
    );
    let names = |body: &[u8]| -> Vec<String> {
        let mut ar = zip::ZipArchive::new(std::io::Cursor::new(body.to_vec())).unwrap();
        (0..ar.len())
            .map(|i| ar.by_index(i).unwrap().name().to_string())
            .collect()
    };

    // Public link directory zip: hidden oversized/many entries don't trip
    // guards and don't appear in the archive.
    let resp = app
        .handle_http(&req("GET", "/s/bobdir", "", None, None))
        .unwrap();
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    let archive = names(&body_bytes(resp));
    assert!(archive.iter().any(|n| n == "visible.txt"), "names: {archive:?}");
    assert!(
        !archive.iter().any(|n| n.contains("secret") || n.contains("huge") || n.contains("many")),
        "leaked hidden entries: {archive:?}"
    );

    // Authenticated multi-path zip applies the same filtered pre-scan.
    let resp = app
        .handle_http(&req(
            "POST",
            "/download-zip",
            "share=s1",
            Some(json!({"paths": ["dir"]})),
            Some(bob),
        ))
        .unwrap();
    assert_eq!(resp.status, 200, "{}", String::from_utf8_lossy(&resp.body));
    let archive = names(&body_bytes(resp));
    assert!(archive.iter().any(|n| n == "dir/visible.txt"), "names: {archive:?}");
    assert!(
        !archive.iter().any(|n| n.contains("secret") || n.contains("huge") || n.contains("many")),
        "leaked hidden entries: {archive:?}"
    );
}
