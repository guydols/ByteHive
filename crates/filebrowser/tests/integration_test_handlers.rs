use bytehive_core::users::{AuthContext, AuthMethod};
use bytehive_core::{FrameworkConfig, HttpRequest, HttpResponse, ShareDef};
use bytehive_filebrowser::{hash_password, now_ms, FileBrowserApp, Inner, PublicLink};
use serde_json::Value;
use std::collections::HashMap;
use tempfile::TempDir;

fn make_fw_config() -> FrameworkConfig {
    FrameworkConfig {
        framework: Default::default(),
        users: vec![],
        groups: vec![],
        api_keys: vec![],
        apps: HashMap::new(),
        logging: Default::default(),
        spaces: Default::default(),
        shares: vec![],
        grants: vec![],
    }
}

fn make_app(tmp: &TempDir, allow_delete: bool) -> std::sync::Arc<FileBrowserApp> {
    make_app_with_limit(tmp, allow_delete, 10 * 1024 * 1024)
}

fn make_app_with_limit(
    tmp: &TempDir,
    allow_delete: bool,
    max_upload_bytes: u64,
) -> std::sync::Arc<FileBrowserApp> {
    let mut cfg = make_fw_config();
    cfg.shares = vec![ShareDef {
        id: "s1".into(),
        name: "Docs".into(),
        path: tmp.path().to_string_lossy().into_owned(),
        owner: "alice".into(),
    }];
    let app = FileBrowserApp::new(&cfg);
    *app.inner.write() = Some(Inner {
        max_upload_bytes,
        allow_delete,
    });
    app
}

fn test_auth() -> AuthContext {
    AuthContext {
        username: "admin".into(),
        display_name: "Admin".into(),
        groups: vec!["admin".into(), "user".into()],
        method: AuthMethod::Session,
    }
}

fn stopped_app() -> std::sync::Arc<FileBrowserApp> {
    FileBrowserApp::new(&make_fw_config())
}

fn req(method: &str, query: &str) -> HttpRequest {
    HttpRequest {
        method: method.to_string(),
        path: String::new(),
        query: query.to_string(),
        headers: HashMap::new(),
        body: vec![],
        auth: Some(test_auth()),
    }
}

fn req_body(method: &str, query: &str, body: Vec<u8>) -> HttpRequest {
    HttpRequest {
        method: method.to_string(),
        path: String::new(),
        query: query.to_string(),
        headers: HashMap::new(),
        body,
        auth: Some(test_auth()),
    }
}

fn json_body(v: serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(&v).unwrap()
}

fn body_json(resp: &HttpResponse) -> Value {
    serde_json::from_slice(&resp.body).expect("response body is not valid JSON")
}

fn body_bytes(resp: HttpResponse) -> Vec<u8> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(resp.collect_body(256 * 1024 * 1024))
        .unwrap()
}

fn body_text(resp: &HttpResponse) -> String {
    String::from_utf8_lossy(&resp.body).into_owned()
}

fn assert_status_with_body(resp: &HttpResponse, expected: u16, context: &str) {
    assert_eq!(
        resp.status,
        expected,
        "{context}: unexpected body: {}",
        body_text(resp)
    );
}

fn assert_html_body_contains(resp: &HttpResponse, needle: &str) {
    assert!(
        resp.content_type.contains("text/html"),
        "expected text/html content type, got {:?} (status {}, body: {})",
        resp.content_type,
        resp.status,
        body_text(resp)
    );
    let body = body_text(resp);
    assert!(
        body.contains(needle),
        "expected HTML response body to contain {needle:?}, got body: {body}"
    );
}

fn assert_body_does_not_contain(resp: &HttpResponse, needle: &str) {
    let body = body_text(resp);
    assert!(
        !body.contains(needle),
        "response body unexpectedly contains {needle:?}: {body}"
    );
}

fn assert_share_error_page(resp: &HttpResponse, expected_msg: &str) {
    assert_status_with_body(resp, 200, "share error page");
    assert_html_body_contains(resp, "Link Error");
    assert_html_body_contains(resp, expected_msg);
}

fn is_ok(r: &HttpResponse) -> bool {
    r.status == 200
}
fn is_400(r: &HttpResponse) -> bool {
    r.status == 400
}
fn is_401(r: &HttpResponse) -> bool {
    r.status == 401
}
fn is_404(r: &HttpResponse) -> bool {
    r.status == 404
}
fn is_500(r: &HttpResponse) -> bool {
    r.status == 500
}

fn write_file(tmp: &TempDir, name: &str, contents: &[u8]) {
    std::fs::write(tmp.path().join(name), contents).unwrap();
}

fn zip_names(body: &[u8]) -> Vec<String> {
    let mut ar = zip::ZipArchive::new(std::io::Cursor::new(body.to_vec())).unwrap();
    (0..ar.len())
        .map(|i| ar.by_index(i).unwrap().name().to_string())
        .collect()
}

fn make_subdir(tmp: &TempDir, name: &str) {
    std::fs::create_dir_all(tmp.path().join(name)).unwrap();
}

#[test]
fn status_not_running() {
    let app = stopped_app();
    let resp = app.handle_status();
    assert!(is_500(&resp));
}

#[test]
fn status_running_fields() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    let resp = app.handle_status();
    assert!(is_ok(&resp));
    let j = body_json(&resp);
    assert!(j["root"].is_string());
    assert_eq!(j["share_count"].as_u64().unwrap(), 0);
    assert_eq!(j["allow_delete"].as_bool().unwrap(), true);
}

#[test]
fn status_counts_only_active_shares() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "f.txt", b"hi");
    let app = make_app(&tmp, true);

    app.shares.write().insert(
        "expired".into(),
        PublicLink {
            token: "expired".into(),
            share_id: "s1".into(),
            prefix: String::new(),
            path: "f.txt".into(),
            is_dir: false,
            name: "f.txt".into(),
            password_protected: false,
            password_hash: None,
            expires_ms: Some(1),
            created_by: "alice".into(),
            created_user_id: String::new(),
            created_ms: now_ms(),
            download_count: 0,
        },
    );

    app.shares.write().insert(
        "active".into(),
        PublicLink {
            token: "active".into(),
            share_id: "s1".into(),
            prefix: String::new(),
            path: "f.txt".into(),
            is_dir: false,
            name: "f.txt".into(),
            password_protected: false,
            password_hash: None,
            expires_ms: None,
            created_by: "alice".into(),
            created_user_id: String::new(),
            created_ms: now_ms(),
            download_count: 0,
        },
    );

    let j = body_json(&app.handle_status());
    assert_eq!(j["share_count"].as_u64().unwrap(), 1);
}

#[test]
fn ls_not_running() {
    let app = stopped_app();
    let resp = app.handle_ls(&req("GET", ""));
    assert!(is_500(&resp));
}

#[test]
fn ls_root_empty_dir() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    let resp = app.handle_ls(&req("GET", ""));
    assert!(is_ok(&resp));
    let j = body_json(&resp);
    assert_eq!(j["entries"].as_array().unwrap().len(), 0);
}

#[test]
fn ls_root_with_files() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "a.txt", b"");
    write_file(&tmp, "b.txt", b"");
    make_subdir(&tmp, "subdir");
    let app = make_app(&tmp, true);
    let resp = app.handle_ls(&req("GET", ""));
    assert!(is_ok(&resp));
    let j = body_json(&resp);
    let entries = j["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 3);

    assert_eq!(entries[0]["is_dir"].as_bool().unwrap(), true);
}

#[test]
fn ls_subdirectory() {
    let tmp = TempDir::new().unwrap();
    make_subdir(&tmp, "sub");
    write_file(&tmp, "sub/child.txt", b"");
    let app = make_app(&tmp, true);
    let resp = app.handle_ls(&req("GET", "path=sub"));
    assert!(is_ok(&resp));
    let j = body_json(&resp);
    let entries = j["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["name"].as_str().unwrap(), "child.txt");
    assert_eq!(entries[0]["path"].as_str().unwrap(), "sub/child.txt");
}

#[test]
fn ls_path_traversal_rejected() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    let resp = app.handle_ls(&req("GET", "path=.."));
    assert!(is_400(&resp));
}

#[test]
fn ls_on_file_returns_400() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "f.txt", b"data");
    let app = make_app(&tmp, true);
    let resp = app.handle_ls(&req("GET", "path=f.txt"));
    assert!(is_400(&resp));
}

#[test]
fn ls_entry_path_includes_parent() {
    let tmp = TempDir::new().unwrap();
    make_subdir(&tmp, "p");
    write_file(&tmp, "p/x.rs", b"");
    let app = make_app(&tmp, true);
    let resp = app.handle_ls(&req("GET", "path=p"));
    let j = body_json(&resp);
    let entries = j["entries"].as_array().unwrap();
    assert_eq!(entries[0]["path"].as_str().unwrap(), "p/x.rs");
}

#[test]
fn download_not_running() {
    let app = stopped_app();
    let resp = app.handle_download(&req("GET", "path=f.txt"));
    assert!(is_500(&resp));
}

#[test]
fn download_missing_path_param() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    let resp = app.handle_download(&req("GET", ""));
    assert!(is_400(&resp));
}

#[test]
fn download_file_ok() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "hello.txt", b"hello world");
    let app = make_app(&tmp, true);
    let resp = app.handle_download(&req("GET", "path=hello.txt"));
    assert!(is_ok(&resp));
    assert_eq!(
        resp.headers
            .get("x-content-type-options")
            .map(String::as_str),
        Some("nosniff")
    );
    assert_eq!(
        resp.headers
            .get("content-security-policy")
            .map(String::as_str),
        Some("sandbox")
    );
    assert_eq!(
        resp.headers
            .get("accept-ranges")
            .map(String::as_str),
        Some("bytes")
    );
    assert!(resp
        .headers
        .get("content-disposition")
        .unwrap()
        .contains("hello.txt"));
    assert_eq!(body_bytes(resp), b"hello world");
}

#[test]
fn download_sets_correct_mime() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "img.png", &[0x89, 0x50, 0x4e, 0x47]);
    let app = make_app(&tmp, true);
    let resp = app.handle_download(&req("GET", "path=img.png"));
    assert!(is_ok(&resp));
    assert_eq!(resp.content_type, "image/png");
}

#[test]
fn download_directory_returns_zip() {
    let tmp = TempDir::new().unwrap();
    make_subdir(&tmp, "mydir");
    write_file(&tmp, "mydir/inner.txt", b"content");
    let app = make_app(&tmp, true);
    let resp = app.handle_download(&req("GET", "path=mydir"));
    assert!(is_ok(&resp));
    assert_eq!(resp.content_type, "application/zip");
    assert!(resp
        .headers
        .get("content-disposition")
        .unwrap()
        .contains("mydir.zip"));
}

#[test]
fn download_traversal_rejected() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    let resp = app.handle_download(&req("GET", "path=../secret"));
    assert!(is_400(&resp));
}

#[test]
fn upload_not_running() {
    let app = stopped_app();
    let resp = app.handle_upload(&req_body("POST", "name=f.txt", b"data".to_vec()));
    assert!(is_500(&resp));
}

#[test]
fn upload_missing_name() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    let resp = app.handle_upload(&req_body("POST", "", b"data".to_vec()));
    assert!(is_400(&resp));
}

#[test]
fn upload_exceeds_limit() {
    let tmp = TempDir::new().unwrap();
    let app = make_app_with_limit(&tmp, true, 4);
    let resp = app.handle_upload(&req_body("POST", "name=f.txt", vec![0u8; 5]));
    assert!(is_400(&resp));
    assert!(String::from_utf8_lossy(&resp.body).contains("limit"));
}

#[test]
fn upload_invalid_name_slash() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    let resp = app.handle_upload(&req_body("POST", "name=a/b.txt", b"d".to_vec()));
    assert!(is_400(&resp));
}

#[test]
fn upload_invalid_name_dotdot() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    let resp = app.handle_upload(&req_body("POST", "name=..", b"d".to_vec()));
    assert!(is_400(&resp));
}

#[test]
fn upload_success_root() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    let resp = app.handle_upload(&req_body("POST", "name=upload.txt", b"abc".to_vec()));
    assert!(is_ok(&resp));
    let j = body_json(&resp);
    assert_eq!(j["ok"].as_bool().unwrap(), true);
    assert!(tmp.path().join("upload.txt").exists());
}

#[test]
fn upload_success_subdir() {
    let tmp = TempDir::new().unwrap();
    make_subdir(&tmp, "sub");
    let app = make_app(&tmp, true);
    let resp = app.handle_upload(&req_body(
        "POST",
        "dir=sub&name=file.txt",
        b"content".to_vec(),
    ));
    assert!(is_ok(&resp));
    let j = body_json(&resp);
    assert_eq!(j["path"].as_str().unwrap(), "sub/file.txt");
    assert!(tmp.path().join("sub/file.txt").exists());
}

#[test]
fn upload_creates_missing_subdir() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    let resp = app.handle_upload(&req_body("POST", "dir=newdir&name=file.txt", b"x".to_vec()));
    assert!(is_ok(&resp));
    assert!(tmp.path().join("newdir/file.txt").exists());
}

#[test]
fn mkdir_not_running() {
    let app = stopped_app();
    let r = req_body("POST", "", json_body(serde_json::json!({"path": "x"})));
    assert!(is_500(&app.handle_mkdir(&r)));
}

#[test]
fn mkdir_invalid_json() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    let r = req_body("POST", "", b"not-json".to_vec());
    assert!(is_400(&app.handle_mkdir(&r)));
}

#[test]
fn mkdir_missing_path_field() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    let r = req_body("POST", "", json_body(serde_json::json!({})));
    assert!(is_400(&app.handle_mkdir(&r)));
}

#[test]
fn mkdir_traversal_rejected() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    let r = req_body(
        "POST",
        "",
        json_body(serde_json::json!({"path": "../escape"})),
    );
    assert!(is_400(&app.handle_mkdir(&r)));
}

#[test]
fn mkdir_success() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    let r = req_body(
        "POST",
        "",
        json_body(serde_json::json!({"path": "newdir/sub"})),
    );
    let resp = app.handle_mkdir(&r);
    assert!(is_ok(&resp));
    assert!(tmp.path().join("newdir/sub").is_dir());
}

#[test]
fn delete_not_running() {
    let app = stopped_app();
    let resp = app.handle_delete(&req("DELETE", "path=f.txt"));
    assert!(is_500(&resp));
}

#[test]
fn delete_when_not_allowed() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "f.txt", b"x");
    let app = make_app(&tmp, false);
    let resp = app.handle_delete(&req("DELETE", "path=f.txt"));
    assert!(is_401(&resp));
    assert!(tmp.path().join("f.txt").exists());
}

#[test]
fn delete_missing_path() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    let resp = app.handle_delete(&req("DELETE", ""));
    assert!(is_400(&resp));
}

#[test]
fn delete_file() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "rm.txt", b"bye");
    let app = make_app(&tmp, true);
    let resp = app.handle_delete(&req("DELETE", "path=rm.txt"));
    assert!(is_ok(&resp));
    assert!(!tmp.path().join("rm.txt").exists());
}

#[test]
fn delete_directory() {
    let tmp = TempDir::new().unwrap();
    make_subdir(&tmp, "rmdir");
    write_file(&tmp, "rmdir/child.txt", b"");
    let app = make_app(&tmp, true);
    let resp = app.handle_delete(&req("DELETE", "path=rmdir"));
    assert!(is_ok(&resp));
    assert!(!tmp.path().join("rmdir").exists());
}

#[test]
fn delete_traversal_rejected() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    let resp = app.handle_delete(&req("DELETE", "path=.."));
    assert!(is_400(&resp));
}

#[test]
fn rename_not_running() {
    let app = stopped_app();
    let r = req_body(
        "POST",
        "",
        json_body(serde_json::json!({"from": "a.txt", "to": "b.txt"})),
    );
    assert!(is_500(&app.handle_rename(&r)));
}

#[test]
fn rename_missing_from() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    let r = req_body("POST", "", json_body(serde_json::json!({"to": "b.txt"})));
    assert!(is_400(&app.handle_rename(&r)));
}

#[test]
fn rename_missing_to() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    let r = req_body("POST", "", json_body(serde_json::json!({"from": "a.txt"})));
    assert!(is_400(&app.handle_rename(&r)));
}

#[test]
fn rename_success() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "old.txt", b"data");
    let app = make_app(&tmp, true);
    let r = req_body(
        "POST",
        "",
        json_body(serde_json::json!({"from": "old.txt", "to": "new.txt"})),
    );
    let resp = app.handle_rename(&r);
    assert!(is_ok(&resp));
    assert!(!tmp.path().join("old.txt").exists());
    assert!(tmp.path().join("new.txt").exists());
}

#[test]
fn rename_traversal_rejected() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    let r = req_body(
        "POST",
        "",
        json_body(serde_json::json!({"from": "../x", "to": "y"})),
    );
    assert!(is_400(&app.handle_rename(&r)));
}

#[test]
fn create_share_not_running() {
    let app = stopped_app();
    let r = req_body("POST", "", json_body(serde_json::json!({"share": "s1", "prefix": "f.txt"})));
    assert!(is_500(&app.handle_create_share(&r, "alice")));
}

#[test]
fn create_share_missing_path() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    let r = req_body("POST", "", json_body(serde_json::json!({})));
    assert!(is_400(&app.handle_create_share(&r, "alice")));
}

#[test]
fn create_share_file_not_found() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    let r = req_body(
        "POST",
        "",
        json_body(serde_json::json!({"share": "s1", "prefix": "ghost.txt"})),
    );
    assert!(is_404(&app.handle_create_share(&r, "alice")));
}

#[test]
fn create_share_file_success() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "share_me.txt", b"content");
    let app = make_app(&tmp, true);
    let r = req_body(
        "POST",
        "",
        json_body(serde_json::json!({"share": "s1", "prefix": "share_me.txt"})),
    );
    let resp = app.handle_create_share(&r, "alice");
    assert!(is_ok(&resp));
    let j = body_json(&resp);
    assert_eq!(j["ok"].as_bool().unwrap(), true);
    let token = j["token"].as_str().unwrap().to_string();
    assert!(!token.is_empty());
    assert_eq!(app.shares.read().get(&token).unwrap().created_by, "alice");
}

#[test]
fn create_share_with_password() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "secret.txt", b"top secret");
    let app = make_app(&tmp, true);
    let r = req_body(
        "POST",
        "",
        json_body(serde_json::json!({"share": "s1", "prefix": "secret.txt", "password": "hunter2"})),
    );
    let resp = app.handle_create_share(&r, "alice");
    assert!(is_ok(&resp));
    let j = body_json(&resp);
    let token = j["token"].as_str().unwrap().to_string();
    let share = app.shares.read().get(&token).cloned().unwrap();
    assert!(share.password_protected);
    assert!(share.password_hash.is_some());
}

#[test]
fn create_share_with_expiry() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "exp.txt", b"");
    let app = make_app(&tmp, true);
    let r = req_body(
        "POST",
        "",
        json_body(serde_json::json!({"share": "s1", "prefix": "exp.txt", "expires_hours": 1})),
    );
    let before = now_ms();
    let resp = app.handle_create_share(&r, "alice");
    assert!(is_ok(&resp));
    let j = body_json(&resp);
    let token = j["token"].as_str().unwrap().to_string();
    let share = app.shares.read().get(&token).cloned().unwrap();
    let exp = share.expires_ms.unwrap();
    assert!(exp > before);
    assert!(exp <= before + 2 * 3600 * 1000);
}

#[test]
fn create_share_url_format() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "f.txt", b"");
    let app = make_app(&tmp, true);
    let r = req_body("POST", "", json_body(serde_json::json!({"share": "s1", "prefix": "f.txt"})));
    let j = body_json(&app.handle_create_share(&r, "alice"));
    let url = j["url"].as_str().unwrap();
    assert!(url.starts_with("/s/"));
}

#[test]
fn list_shares_empty() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    let j = body_json(&app.handle_list_shares(&req("GET", "")));
    assert_eq!(j["shares"].as_array().unwrap().len(), 0);
}

#[test]
fn list_shares_excludes_expired() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "f.txt", b"");
    let app = make_app(&tmp, true);

    app.shares.write().insert(
        "tok1".into(),
        PublicLink {
            token: "tok1".into(),
            share_id: "s1".into(),
            prefix: String::new(),
            path: "f.txt".into(),
            is_dir: false,
            name: "f.txt".into(),
            password_protected: false,
            password_hash: None,
            expires_ms: Some(1),
            created_by: "alice".into(),
            created_user_id: String::new(),
            created_ms: now_ms(),
            download_count: 0,
        },
    );
    app.shares.write().insert(
        "tok2".into(),
        PublicLink {
            token: "tok2".into(),
            share_id: "s1".into(),
            prefix: String::new(),
            path: "f.txt".into(),
            is_dir: false,
            name: "f.txt".into(),
            password_protected: false,
            password_hash: None,
            expires_ms: None,
            created_by: "alice".into(),
            created_user_id: String::new(),
            created_ms: now_ms(),
            download_count: 0,
        },
    );

    let j = body_json(&app.handle_list_shares(&req("GET", "")));
    assert_eq!(j["shares"].as_array().unwrap().len(), 1);
    assert_eq!(j["shares"][0]["token"], "tok2");
    assert_eq!(j["shares"][0]["can_manage"], true);
}

#[test]
fn delete_share_missing_token() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    let resp = app.handle_delete_share(&req("DELETE", ""), "alice", "user");
    assert!(is_400(&resp));
}

#[test]
fn delete_share_not_found() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    let resp = app.handle_delete_share(&req("DELETE", "token=ghost"), "alice", "user");
    assert!(is_404(&resp));
}

#[test]
fn delete_share_unauthorized_other_user() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "f.txt", b"");
    let app = make_app(&tmp, true);
    app.shares.write().insert(
        "tok".into(),
        PublicLink {
            token: "tok".into(),
            share_id: "s1".into(),
            prefix: String::new(),
            path: "f.txt".into(),
            is_dir: false,
            name: "f.txt".into(),
            password_protected: false,
            password_hash: None,
            expires_ms: None,
            created_by: "alice".into(),
            created_user_id: String::new(),
            created_ms: now_ms(),
            download_count: 0,
        },
    );
    let resp = app.handle_delete_share(&req("DELETE", "token=tok"), "bob", "user");
    assert!(is_401(&resp));
}

#[test]
fn delete_share_own_share() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "f.txt", b"");
    let app = make_app(&tmp, true);
    app.shares.write().insert(
        "tok".into(),
        PublicLink {
            token: "tok".into(),
            share_id: "s1".into(),
            prefix: String::new(),
            path: "f.txt".into(),
            is_dir: false,
            name: "f.txt".into(),
            password_protected: false,
            password_hash: None,
            expires_ms: None,
            created_by: "alice".into(),
            created_user_id: String::new(),
            created_ms: now_ms(),
            download_count: 0,
        },
    );
    let resp = app.handle_delete_share(&req("DELETE", "token=tok"), "alice", "user");
    assert!(is_ok(&resp));
    assert!(!app.shares.read().contains_key("tok"));
}

#[test]
fn delete_share_admin_can_delete_anybodys() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "f.txt", b"");
    let app = make_app(&tmp, true);
    app.shares.write().insert(
        "tok".into(),
        PublicLink {
            token: "tok".into(),
            share_id: "s1".into(),
            prefix: String::new(),
            path: "f.txt".into(),
            is_dir: false,
            name: "f.txt".into(),
            password_protected: false,
            password_hash: None,
            expires_ms: None,
            created_by: "alice".into(),
            created_user_id: String::new(),
            created_ms: now_ms(),
            download_count: 0,
        },
    );
    let resp = app.handle_delete_share(&req("DELETE", "token=tok"), "bob", "admin");
    assert!(is_ok(&resp));
}

fn insert_share(app: &FileBrowserApp, token: &str, path: &str, password: Option<&str>) {
    app.shares.write().insert(
        token.into(),
        PublicLink {
            token: token.into(),
            share_id: "s1".into(),
            prefix: String::new(),
            path: path.into(),
            is_dir: false,
            name: path.into(),
            password_protected: password.is_some(),
            password_hash: password.map(hash_password),
            expires_ms: None,
            created_by: "alice".into(),
            created_user_id: String::new(),
            created_ms: now_ms(),
            download_count: 0,
        },
    );
}

#[test]
fn share_access_not_running() {
    let app = stopped_app();
    let resp = app.handle_share_access(&req("GET", ""), "tok");
    assert!(is_500(&resp));
}

#[test]
fn share_access_invalid_token_returns_html_error() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "f.txt", b"INVALID_TOKEN_SECRET_CONTENT");
    let app = make_app(&tmp, true);
    let resp = app.handle_share_access(&req("GET", ""), "badtoken");
    assert_share_error_page(&resp, "This share link is not valid or has expired.");
    assert_body_does_not_contain(&resp, "INVALID_TOKEN_SECRET_CONTENT");
    assert!(app.shares.read().is_empty());
}

#[test]
fn share_access_expired_returns_html_error() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "f.txt", b"EXPIRED_SECRET_CONTENT");
    let app = make_app(&tmp, true);
    app.shares.write().insert(
        "tok".into(),
        PublicLink {
            token: "tok".into(),
            share_id: "s1".into(),
            prefix: String::new(),
            path: "f.txt".into(),
            is_dir: false,
            name: "f.txt".into(),
            password_protected: false,
            password_hash: None,
            expires_ms: Some(1),
            created_by: "alice".into(),
            created_user_id: String::new(),
            created_ms: now_ms(),
            download_count: 0,
        },
    );
    let resp = app.handle_share_access(&req("GET", ""), "tok");
    assert_share_error_page(&resp, "This share link is not valid or has expired.");
    assert_body_does_not_contain(&resp, "EXPIRED_SECRET_CONTENT");
    assert_eq!(
        app.shares.read().get("tok").unwrap().download_count,
        0,
        "expired link must not increment download_count"
    );
}

#[test]
fn share_access_file_download() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "dl.txt", b"file content");
    let app = make_app(&tmp, true);
    insert_share(&app, "tok", "dl.txt", None);
    let resp = app.handle_share_access(&req("GET", ""), "tok");
    assert!(is_ok(&resp));
    assert_eq!(body_bytes(resp), b"file content");
}

#[test]
fn share_access_increments_download_count() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "dl.txt", b"x");
    let app = make_app(&tmp, true);
    insert_share(&app, "tok", "dl.txt", None);
    app.handle_share_access(&req("GET", ""), "tok");
    assert_eq!(app.shares.read().get("tok").unwrap().download_count, 1);
}

#[test]
fn share_access_password_protected_get_shows_form() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "sec.txt", b"GET_FORM_SECRET_CONTENT");
    let app = make_app(&tmp, true);
    insert_share(&app, "tok", "sec.txt", Some("pw123"));
    let resp = app.handle_share_access(&req("GET", ""), "tok");
    assert_status_with_body(&resp, 200, "password form GET");
    assert_html_body_contains(&resp, "Password Required");
    assert_html_body_contains(&resp, "<form method=\"post\" action=\"/s/tok\">");
    assert_body_does_not_contain(&resp, "Incorrect password");
    assert_body_does_not_contain(&resp, "GET_FORM_SECRET_CONTENT");
    assert_eq!(
        app.shares.read().get("tok").unwrap().download_count,
        0,
        "password form GET must not increment download_count"
    );
}

#[test]
fn share_access_wrong_password_shows_error_form() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "sec.txt", b"WRONG_PW_SECRET_CONTENT");
    let app = make_app(&tmp, true);
    insert_share(&app, "tok", "sec.txt", Some("pw123"));
    let post = req_body(
        "POST",
        "",
        json_body(serde_json::json!({"password": "wrong"})),
    );
    let resp = app.handle_share_access(&post, "tok");
    assert_status_with_body(&resp, 200, "wrong password");
    assert_html_body_contains(&resp, "Password Required");
    assert_html_body_contains(&resp, "<form method=\"post\" action=\"/s/tok\">");
    assert_html_body_contains(&resp, "Incorrect password");
    assert_body_does_not_contain(&resp, "WRONG_PW_SECRET_CONTENT");
    let share = app.shares.read().get("tok").cloned().unwrap();
    assert_eq!(
        share.download_count, 0,
        "wrong password must not increment download_count"
    );
    // The failed attempt counted against this token|ip bucket: four more
    // failures are still answered, then the next attempt is rate-limited.
    for _ in 0..4 {
        let resp = app.handle_share_access(&post, "tok");
        assert_eq!(resp.status, 200);
        assert_html_body_contains(&resp, "Incorrect password");
    }
    let correct = req_body(
        "POST",
        "",
        json_body(serde_json::json!({"password": "pw123"})),
    );
    let resp = app.handle_share_access(&correct, "tok");
    assert_eq!(resp.status, 429);
}

#[test]
fn share_access_correct_password_downloads_file() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "sec.txt", b"secret content");
    let app = make_app(&tmp, true);
    insert_share(&app, "tok", "sec.txt", Some("pw123"));
    let post = req_body(
        "POST",
        "",
        json_body(serde_json::json!({"password": "pw123"})),
    );
    let resp = app.handle_share_access(&post, "tok");
    assert!(is_ok(&resp));
    assert_eq!(body_bytes(resp), b"secret content");
    assert_eq!(
        app.shares.read().get("tok").unwrap().download_count,
        1,
        "successful password access must increment download_count"
    );
}

#[test]
fn share_access_file_deleted_returns_html_error() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "unrelated.txt", b"UNRELATED_SECRET_CONTENT");
    let app = make_app(&tmp, true);
    insert_share(&app, "tok", "vanished.txt", None);
    let resp = app.handle_share_access(&req("GET", ""), "tok");
    assert_share_error_page(&resp, "The shared file no longer exists.");
    assert_body_does_not_contain(&resp, "UNRELATED_SECRET_CONTENT");
    assert_eq!(
        app.shares.read().get("tok").unwrap().download_count,
        0,
        "missing file must not increment download_count"
    );
}

#[test]
fn preview_not_running() {
    let app = stopped_app();
    assert!(is_500(&app.handle_preview(&req("GET", "path=f.txt"))));
}

#[test]
fn preview_missing_path() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    assert!(is_400(&app.handle_preview(&req("GET", ""))));
}

#[test]
fn preview_directory_returns_400() {
    let tmp = TempDir::new().unwrap();
    make_subdir(&tmp, "dir");
    let app = make_app(&tmp, true);
    assert!(is_400(&app.handle_preview(&req("GET", "path=dir"))));
}

#[test]
fn preview_file_returns_inline_disposition() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "img.png", &[0x89, 0x50, 0x4e, 0x47]);
    let app = make_app(&tmp, true);
    let resp = app.handle_preview(&req("GET", "path=img.png"));
    assert!(is_ok(&resp));
    assert!(resp
        .headers
        .get("content-disposition")
        .unwrap()
        .starts_with("inline"));
    assert!(resp.headers.contains_key("cache-control"));
}

#[test]
fn read_not_running() {
    let app = stopped_app();
    assert!(is_500(&app.handle_read(&req("GET", "path=f.txt"))));
}

#[test]
fn read_missing_path() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    assert!(is_400(&app.handle_read(&req("GET", ""))));
}

#[test]
fn read_directory_returns_400() {
    let tmp = TempDir::new().unwrap();
    make_subdir(&tmp, "d");
    let app = make_app(&tmp, true);
    assert!(is_400(&app.handle_read(&req("GET", "path=d"))));
}

#[test]
fn read_text_file_ok() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "hello.rs", b"fn main() {}");
    let app = make_app(&tmp, true);
    let resp = app.handle_read(&req("GET", "path=hello.rs"));
    assert!(is_ok(&resp));
    assert_eq!(
        resp.headers
            .get("x-content-type-options")
            .map(String::as_str),
        Some("nosniff")
    );
    let j = body_json(&resp);
    assert_eq!(j["content"].as_str().unwrap(), "fn main() {}");
    assert_eq!(j["is_binary"], false);
    assert_eq!(j["hash"], bytehive_filebrowser::crypto::content_hash(b"fn main() {}"));
    assert_eq!(j["language"].as_str().unwrap(), "rust");
}

#[test]
fn read_binary_without_force_returns_400() {
    let tmp = TempDir::new().unwrap();

    write_file(&tmp, "bin.bin", &[0x00, 0x01, 0x02, 0x03]);
    let app = make_app(&tmp, true);
    let resp = app.handle_read(&req("GET", "path=bin.bin"));
    assert!(is_400(&resp));
}

#[test]
fn read_binary_with_force_ok() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "bin.bin", &[0x41, 0x42]);
    let app = make_app(&tmp, true);
    let resp = app.handle_read(&req("GET", "path=bin.bin&force=1"));
    assert!(is_ok(&resp));
    let j = body_json(&resp);
    assert_eq!(j["forced"].as_bool().unwrap(), true);
}

#[test]
fn read_traversal_rejected() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    assert!(is_400(&app.handle_read(&req("GET", "path=../secret"))));
}

#[test]
fn write_not_running() {
    let app = stopped_app();
    let r = req_body(
        "POST",
        "",
        json_body(serde_json::json!({"path": "f.txt", "content": "hi"})),
    );
    assert!(is_500(&app.handle_write(&r)));
}

#[test]
fn write_invalid_json() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    let r = req_body("POST", "", b"!!!".to_vec());
    assert!(is_400(&app.handle_write(&r)));
}

#[test]
fn write_missing_path() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    let r = req_body("POST", "", json_body(serde_json::json!({"content": "hi"})));
    assert!(is_400(&app.handle_write(&r)));
}

#[test]
fn write_missing_content() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    let r = req_body("POST", "", json_body(serde_json::json!({"share": "s1", "prefix": "f.txt"})));
    assert!(is_400(&app.handle_write(&r)));
}

#[test]
fn write_known_extension_ok() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    let r = req_body(
        "POST",
        "",
        json_body(serde_json::json!({"path": "notes.md", "content": "# hi"})),
    );
    let resp = app.handle_write(&r);
    assert!(is_ok(&resp));
    assert_eq!(
        std::fs::read_to_string(tmp.path().join("notes.md")).unwrap(),
        "# hi"
    );
}

#[test]
fn write_unknown_extension_without_force_rejected() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    let r = req_body(
        "POST",
        "",
        json_body(serde_json::json!({"path": "blob.xyz", "content": "data"})),
    );
    assert!(is_400(&app.handle_write(&r)));
}

#[test]
fn write_unknown_extension_with_force_ok() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    let r = req_body(
        "POST",
        "",
        json_body(serde_json::json!({"path": "blob.xyz", "content": "data", "force": true})),
    );
    let resp = app.handle_write(&r);
    assert!(is_ok(&resp));
}

#[test]
fn write_exceeds_limit() {
    let tmp = TempDir::new().unwrap();
    let app = make_app_with_limit(&tmp, true, 4);
    let big = "x".repeat(1000);
    let r = req_body(
        "POST",
        "",
        json_body(serde_json::json!({"path": "f.txt", "content": big})),
    );
    assert!(is_400(&app.handle_write(&r)));
}

#[test]
fn copy_not_running() {
    let app = stopped_app();
    let r = req_body(
        "POST",
        "",
        json_body(serde_json::json!({"from": "a.txt", "to": "b.txt"})),
    );
    assert!(is_500(&app.handle_copy(&r)));
}

#[test]
fn copy_missing_from() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    let r = req_body("POST", "", json_body(serde_json::json!({"to": "b.txt"})));
    assert!(is_400(&app.handle_copy(&r)));
}

#[test]
fn copy_missing_to() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    let r = req_body("POST", "", json_body(serde_json::json!({"from": "a.txt"})));
    assert!(is_400(&app.handle_copy(&r)));
}

#[test]
fn copy_source_not_found() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    let r = req_body(
        "POST",
        "",
        json_body(serde_json::json!({"from": "missing.txt", "to": "b.txt"})),
    );
    assert!(is_404(&app.handle_copy(&r)));
}

#[test]
fn copy_destination_exists() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "a.txt", b"a");
    write_file(&tmp, "b.txt", b"b");
    let app = make_app(&tmp, true);
    let r = req_body(
        "POST",
        "",
        json_body(serde_json::json!({"from": "a.txt", "to": "b.txt"})),
    );
    assert!(is_400(&app.handle_copy(&r)));
}

#[test]
fn copy_file_ok() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "orig.txt", b"original");
    let app = make_app(&tmp, true);
    let r = req_body(
        "POST",
        "",
        json_body(serde_json::json!({"from": "orig.txt", "to": "copy.txt"})),
    );
    let resp = app.handle_copy(&r);
    assert!(is_ok(&resp));
    assert_eq!(
        std::fs::read(tmp.path().join("copy.txt")).unwrap(),
        b"original"
    );
    assert!(tmp.path().join("orig.txt").exists());
}

#[test]
fn copy_directory_ok() {
    let tmp = TempDir::new().unwrap();
    make_subdir(&tmp, "src_dir");
    write_file(&tmp, "src_dir/inner.txt", b"inner");
    let app = make_app(&tmp, true);
    let r = req_body(
        "POST",
        "",
        json_body(serde_json::json!({"from": "src_dir", "to": "dst_dir"})),
    );
    let resp = app.handle_copy(&r);
    assert!(is_ok(&resp));
    assert_eq!(
        std::fs::read(tmp.path().join("dst_dir/inner.txt")).unwrap(),
        b"inner"
    );
}

#[test]
fn search_not_running() {
    let app = stopped_app();
    assert!(is_500(&app.handle_search(&req("GET", "q=foo"))));
}

#[test]
fn search_missing_query() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    assert!(is_400(&app.handle_search(&req("GET", ""))));
}

#[test]
fn search_finds_matching_file() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "readme.md", b"");
    write_file(&tmp, "other.txt", b"");
    let app = make_app(&tmp, true);
    let resp = app.handle_search(&req("GET", "q=readme"));
    assert!(is_ok(&resp));
    let j = body_json(&resp);
    let results = j["results"].as_array().unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["name"].as_str().unwrap(), "readme.md");
}

#[test]
fn search_case_insensitive() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "README.md", b"");
    let app = make_app(&tmp, true);
    let resp = app.handle_search(&req("GET", "q=readme"));
    assert!(is_ok(&resp));
    let j = body_json(&resp);
    assert_eq!(j["results"].as_array().unwrap().len(), 1);
}

#[test]
fn search_finds_in_subdirectory() {
    let tmp = TempDir::new().unwrap();
    make_subdir(&tmp, "docs");
    write_file(&tmp, "docs/guide.md", b"");
    let app = make_app(&tmp, true);
    let resp = app.handle_search(&req("GET", "q=guide"));
    let j = body_json(&resp);
    assert_eq!(j["results"].as_array().unwrap().len(), 1);
}

#[test]
fn search_respects_max_results() {
    let tmp = TempDir::new().unwrap();
    for i in 0..10 {
        write_file(&tmp, &format!("file{i}.txt"), b"");
    }
    let app = make_app(&tmp, true);
    let resp = app.handle_search(&req("GET", "q=file&max_results=3"));
    let j = body_json(&resp);
    let results = j["results"].as_array().unwrap();
    assert!(results.len() <= 3);
    assert_eq!(j["truncated"].as_bool().unwrap(), true);
}

#[test]
fn detect_not_running() {
    let app = stopped_app();
    assert!(is_500(&app.handle_detect(&req("GET", "path=f.txt"))));
}

#[test]
fn detect_missing_path() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    assert!(is_400(&app.handle_detect(&req("GET", ""))));
}

#[test]
fn detect_not_found() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    assert!(is_404(&app.handle_detect(&req("GET", "path=ghost.txt"))));
}

#[test]
fn detect_known_text_extension() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "main.rs", b"fn main() {}");
    let app = make_app(&tmp, true);
    let j = body_json(&app.handle_detect(&req("GET", "path=main.rs")));
    assert_eq!(j["is_text"].as_bool().unwrap(), true);
    assert_eq!(j["by_extension"].as_bool().unwrap(), true);
    assert_eq!(j["language"].as_str().unwrap(), "rust");
    assert_eq!(j["is_dir"].as_bool().unwrap(), false);
}

#[test]
fn detect_directory() {
    let tmp = TempDir::new().unwrap();
    make_subdir(&tmp, "mydir");
    let app = make_app(&tmp, true);
    let j = body_json(&app.handle_detect(&req("GET", "path=mydir")));
    assert_eq!(j["is_dir"].as_bool().unwrap(), true);
    assert_eq!(j["by_content"].as_bool().unwrap(), false);
}

#[test]
fn detect_binary_file() {
    let tmp = TempDir::new().unwrap();

    write_file(&tmp, "data.bin", &[0x00; 100]);
    let app = make_app(&tmp, true);
    let j = body_json(&app.handle_detect(&req("GET", "path=data.bin")));
    assert_eq!(j["by_extension"].as_bool().unwrap(), false);
    assert_eq!(j["by_content"].as_bool().unwrap(), false);
    assert_eq!(j["is_text"].as_bool().unwrap(), false);
}

// ---- Step 1b SafeRoot hardening ----

#[test]
fn bh_filesync_blocked_on_handlers() {
    let tmp = TempDir::new().unwrap();
    std::fs::create_dir_all(tmp.path().join(".bh_filesync/trash")).unwrap();
    write_file(&tmp, ".bh_filesync/deletion-ledger.json", b"{\"entries\":{}}");
    write_file(&tmp, ".bh_filesync/trash/secret.txt", b"secret");
    write_file(&tmp, "ok.txt", b"ok");
    let app = make_app(&tmp, true);

    // ls / search
    assert!(is_400(&app.handle_ls(&req("GET", "path=.bh_filesync"))));
    assert!(is_400(&app.handle_ls(&req("GET", "path=sub/../.bh_filesync"))));
    assert!(is_400(&app.handle_search(&req("GET", "path=.bh_filesync&q=secret"))));
    // download / preview / read / detect
    assert!(is_400(&app.handle_download(&req(
        "GET",
        "path=.bh_filesync/deletion-ledger.json"
    ))));
    assert!(is_400(&app.handle_preview(&req(
        "GET",
        "path=.bh_filesync/trash/secret.txt"
    ))));
    assert!(is_400(&app.handle_read(&req(
        "GET",
        "path=.bh_filesync/trash/secret.txt"
    ))));
    assert!(is_400(&app.handle_detect(&req(
        "GET",
        "path=.bh_filesync/deletion-ledger.json"
    ))));
    // mutations
    assert!(is_400(&app.handle_upload(&req_body(
        "POST",
        "dir=.bh_filesync&name=x.txt",
        b"x".to_vec()
    ))));
    let r = req_body(
        "POST",
        "",
        json_body(serde_json::json!({"path": ".bh_filesync/action-journal.jsonl", "content": "x", "force": true})),
    );
    assert!(is_400(&app.handle_write(&r)));
    assert!(is_400(&app.handle_delete(&req(
        "DELETE",
        "path=.bh_filesync/trash/secret.txt"
    ))));
    let r = req_body(
        "POST",
        "",
        json_body(serde_json::json!({"path": ".bh_filesync/newdir"})),
    );
    assert!(is_400(&app.handle_mkdir(&r)));
    // normal access still works
    let resp = app.handle_download(&req("GET", "path=ok.txt"));
    assert!(is_ok(&resp));
    assert_eq!(body_bytes(resp), b"ok");
}

#[test]
fn backslash_is_regular_filename_in_handlers() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "a\\b.txt", b"weird");
    let app = make_app(&tmp, true);

    let j = body_json(&app.handle_ls(&req("GET", "")));
    let names: Vec<&str> = j["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["name"].as_str())
        .collect();
    assert!(names.contains(&"a\\b.txt"), "names: {names:?}");

    let resp = app.handle_download(&req("GET", "path=a\\b.txt"));
    assert!(is_ok(&resp));
    assert_eq!(body_bytes(resp), b"weird");

    let resp = app.handle_read(&req("GET", "path=a\\b.txt"));
    assert!(is_ok(&resp));
    assert_eq!(body_json(&resp)["content"].as_str().unwrap(), "weird");

    let resp = app.handle_upload(&req_body(
        "POST",
        "name=c\\d.txt",
        b"uploaded".to_vec(),
    ));
    assert!(is_ok(&resp), "status={}", resp.status);
    assert_eq!(std::fs::read(tmp.path().join("c\\d.txt")).unwrap(), b"uploaded");

    let r = req_body(
        "POST",
        "",
        json_body(serde_json::json!({"path": "e\\f.txt", "content": "written"})),
    );
    let resp = app.handle_write(&r);
    assert!(is_ok(&resp), "status={}", resp.status);
    assert_eq!(std::fs::read(tmp.path().join("e\\f.txt")).unwrap(), b"written");
}

#[test]
fn symlinks_omitted_and_rejected_in_handlers() {
    use std::os::unix::fs::symlink;
    let tmp = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    write_file(&outside, "secret.txt", b"SECRET");
    std::fs::create_dir_all(outside.path().join("outdir")).unwrap();
    std::fs::write(outside.path().join("outdir/x.txt"), b"SECRET").unwrap();
    write_file(&tmp, "real.txt", b"real");
    symlink(
        outside.path().join("secret.txt"),
        tmp.path().join("link.txt"),
    )
    .unwrap();
    symlink(outside.path(), tmp.path().join("linkdir")).unwrap();

    let app = make_app(&tmp, true);

    // Listing omits symlinks entirely.
    let j = body_json(&app.handle_ls(&req("GET", "")));
    let names: Vec<&str> = j["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|e| e["name"].as_str())
        .collect();
    assert_eq!(names, vec!["real.txt"]);

    // Direct access to symlink paths is rejected (400) without leaking data.
    for query in [
        "path=link.txt",
        "path=linkdir",
        "path=linkdir/secret.txt",
        "path=linkdir/x.txt",
    ] {
        assert!(is_400(&app.handle_download(&req("GET", query))), "{query}");
        assert!(is_400(&app.handle_read(&req("GET", query))), "{query}");
        assert!(is_400(&app.handle_preview(&req("GET", query))), "{query}");
        assert!(is_400(&app.handle_detect(&req("GET", query))), "{query}");
        assert!(is_400(&app.handle_ls(&req("GET", query))), "{query}");
    }

    // Search never descends through symlinks.
    let j = body_json(&app.handle_search(&req("GET", "q=secret")));
    assert_eq!(j["results"].as_array().unwrap().len(), 0);

    // Share creation via symlink path is rejected.
    let r = req_body(
        "POST",
        "",
        json_body(serde_json::json!({"share": "s1", "prefix": "link.txt"})),
    );
    assert!(is_400(&app.handle_create_share(&r, "alice")));
}

#[test]
fn symlink_share_root_rejected_by_handlers() {
    use std::os::unix::fs::symlink;
    let tmp = TempDir::new().unwrap();
    let root_link = tmp.path().join("rootlink");
    symlink(tmp.path(), &root_link).unwrap();
    let mut cfg = make_fw_config();
    cfg.shares = vec![ShareDef {
        id: "s1".into(),
        name: "Docs".into(),
        path: root_link.to_string_lossy().into_owned(),
        owner: "alice".into(),
    }];
    let app = FileBrowserApp::new(&cfg);
    *app.inner.write() = Some(Inner {
        max_upload_bytes: 10 * 1024 * 1024,
        allow_delete: true,
    });
    assert!(is_400(&app.handle_ls(&req("GET", ""))));
    assert!(is_400(&app.handle_download(&req("GET", "path=f.txt"))));
}

fn req_with_headers(method: &str, query: &str, headers: &[(&str, &str)]) -> HttpRequest {
    let mut r = req(method, query);
    for (k, v) in headers {
        r.headers.insert((*k).into(), (*v).into());
    }
    r
}

#[test]
fn download_range_requests_and_streaming_edge_cases() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "data.bin", b"0123456789");
    write_file(&tmp, "empty.bin", b"");
    let app = make_app(&tmp, true);

    let cases: [(&str, &str, &str, &[u8]); 6] = [
        ("bytes=2-5", "206", "bytes 2-5/10", b"2345"),
        ("bytes=7-", "206", "bytes 7-9/10", b"789"),
        ("bytes=-3", "206", "bytes 7-9/10", b"789"),
        ("bytes=5-100", "206", "bytes 5-9/10", b"56789"),
        ("bytes=0-0", "206", "bytes 0-0/10", b"0"),
        ("bytes=9-9", "206", "bytes 9-9/10", b"9"),
    ];
    for (range, status, content_range, expected) in cases {
        let resp = app.handle_download(&req_with_headers(
            "GET",
            "path=data.bin",
            &[("range", range)],
        ));
        assert_eq!(resp.status.to_string(), status, "range={range}");
        assert_eq!(
            resp.headers.get("content-range").map(String::as_str),
            Some(content_range),
            "range={range}"
        );
        let expected_len = expected.len().to_string();
        assert_eq!(
            resp.headers.get("content-length").map(String::as_str),
            Some(expected_len.as_str()),
            "range={range}"
        );
        assert_eq!(
            resp.headers.get("accept-ranges").map(String::as_str),
            Some("bytes")
        );
        assert_eq!(
            resp.headers
                .get("x-content-type-options")
                .map(String::as_str),
            Some("nosniff")
        );
        assert_eq!(
            resp.headers
                .get("content-security-policy")
                .map(String::as_str),
            Some("sandbox")
        );
        assert_eq!(body_bytes(resp), expected, "range={range}");
    }

    // Unsatisfiable ranges -> 416 with Content-Range */total.
    for range in ["bytes=10-", "bytes=12-15", "bytes=-0"] {
        let resp = app.handle_download(&req_with_headers(
            "GET",
            "path=data.bin",
            &[("range", range)],
        ));
        assert_eq!(resp.status, 416, "range={range}");
        assert_eq!(
            resp.headers.get("content-range").map(String::as_str),
            Some("bytes */10"),
            "range={range}"
        );
        assert!(body_bytes(resp).is_empty(), "range={range}");
    }

    // Malformed / multi-range headers are ignored and yield the full 200.
    for range in ["bytes=0-1,3-4", "garbage", "bytes=5-2", "bytes=-"] {
        let resp = app.handle_download(&req_with_headers(
            "GET",
            "path=data.bin",
            &[("range", range)],
        ));
        assert_eq!(resp.status, 200, "range={range}");
        assert!(resp.headers.get("content-range").is_none(), "range={range}");
        assert_eq!(
            resp.headers.get("content-length").map(String::as_str),
            Some("10"),
            "range={range}"
        );
        assert_eq!(body_bytes(resp), b"0123456789", "range={range}");
    }

    // Empty files: full response is 200 with zero length; any range is 416.
    let resp = app.handle_download(&req("GET", "path=empty.bin"));
    assert_eq!(resp.status, 200);
    assert_eq!(
        resp.headers.get("accept-ranges").map(String::as_str),
        Some("bytes")
    );
    assert_eq!(
        resp.headers.get("content-length").map(String::as_str),
        Some("0")
    );
    assert!(body_bytes(resp).is_empty());

    let resp = app.handle_download(&req_with_headers(
        "GET",
        "path=empty.bin",
        &[("range", "bytes=0-")],
    ));
    assert_eq!(resp.status, 416);
    assert_eq!(
        resp.headers.get("content-range").map(String::as_str),
        Some("bytes */0")
    );
}

#[test]
fn share_access_supports_ranges_streaming_and_security_headers() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "dl.txt", b"0123456789");
    let app = make_app(&tmp, true);
    insert_share(&app, "tok", "dl.txt", None);

    let resp = app.handle_share_access(
        &req_with_headers("GET", "", &[("range", "bytes=-4")]),
        "tok",
    );
    assert_eq!(resp.status, 206);
    assert_eq!(
        resp.headers.get("content-range").map(String::as_str),
        Some("bytes 6-9/10")
    );
    assert_eq!(
        resp.headers.get("content-length").map(String::as_str),
        Some("4")
    );
    assert_eq!(
        resp.headers.get("accept-ranges").map(String::as_str),
        Some("bytes")
    );
    assert!(resp
        .headers
        .get("content-disposition")
        .unwrap()
        .starts_with("attachment;"));
    assert_eq!(
        resp.headers
            .get("x-content-type-options")
            .map(String::as_str),
        Some("nosniff")
    );
    assert_eq!(
        resp.headers
            .get("content-security-policy")
            .map(String::as_str),
        Some("sandbox")
    );
    assert_eq!(body_bytes(resp), b"6789");
    assert_eq!(
        app.shares.read().get("tok").unwrap().download_count,
        1
    );
}

#[test]
fn zip_downloads_stream_with_headers_and_valid_archives() {
    let tmp = TempDir::new().unwrap();
    make_subdir(&tmp, "zdir");
    write_file(&tmp, "zdir/a.txt", b"aaa");
    let big = vec![b'x'; 70 * 1024];
    std::fs::write(tmp.path().join("zdir/big.bin"), &big).unwrap();
    let app = make_app(&tmp, true);

    // Directory download -> streamed zip.
    let resp = app.handle_download(&req("GET", "path=zdir"));
    assert_eq!(resp.status, 200);
    assert_eq!(resp.content_type, "application/zip");
    let declared: u64 = resp
        .headers
        .get("content-length")
        .expect("zip content-length")
        .parse()
        .unwrap();
    assert!(declared > 0);
    assert_eq!(
        resp.headers
            .get("x-content-type-options")
            .map(String::as_str),
        Some("nosniff")
    );
    assert_eq!(
        resp.headers
            .get("content-security-policy")
            .map(String::as_str),
        Some("sandbox")
    );
    let cd = resp.headers.get("content-disposition").unwrap();
    assert!(cd.is_ascii());
    assert!(cd.starts_with("attachment;"));
    assert!(cd.contains("zdir.zip"));
    let body = body_bytes(resp);
    assert_eq!(body.len() as u64, declared);
    let mut names = zip_names(&body);
    names.sort();
    assert_eq!(names, vec!["a.txt", "big.bin"]);
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(body)).unwrap();
    let mut extracted = Vec::new();
    std::io::Read::read_to_end(&mut archive.by_name("big.bin").unwrap(), &mut extracted).unwrap();
    assert_eq!(extracted, big);

    // Multi-path download -> streamed zip.
    let resp = app.handle_download_zip(&req_body(
        "POST",
        "",
        json_body(serde_json::json!({"paths": ["zdir"]})),
    ));
    assert_eq!(resp.status, 200);
    assert_eq!(resp.content_type, "application/zip");
    let declared: u64 = resp
        .headers
        .get("content-length")
        .expect("zip_paths content-length")
        .parse()
        .unwrap();
    let cd = resp.headers.get("content-disposition").unwrap();
    assert!(cd.is_ascii());
    assert!(cd.contains("multi-download.zip"));
    assert_eq!(
        resp.headers
            .get("content-security-policy")
            .map(String::as_str),
        Some("sandbox")
    );
    let body = body_bytes(resp);
    assert_eq!(body.len() as u64, declared);
    let mut names = zip_names(&body);
    names.sort();
    assert_eq!(names, vec!["zdir/", "zdir/a.txt", "zdir/big.bin"]);

    // Directory share link -> streamed zip with security headers.
    insert_share(&app, "dirtok", "zdir", None);
    let resp = app.handle_share_access(&req("GET", ""), "dirtok");
    assert_eq!(resp.status, 200);
    assert_eq!(
        resp.headers
            .get("x-content-type-options")
            .map(String::as_str),
        Some("nosniff")
    );
    assert_eq!(
        resp.headers
            .get("content-security-policy")
            .map(String::as_str),
        Some("sandbox")
    );
    let body = body_bytes(resp);
    assert!(zip_names(&body).iter().any(|n| n == "a.txt"));
}

#[test]
fn preview_and_thumb_force_attachment_for_active_mime() {
    let tmp = TempDir::new().unwrap();
    let html = b"<script>alert(1)</script>";
    let svg = b"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>";
    let xml = b"<root/>";
    let xhtml = b"<html><body>x</body></html>";
    let png = b"\x89PNG\r\n\x1a\n";
    let pdf = b"%PDF-1.4";
    write_file(&tmp, "evil.html", html);
    write_file(&tmp, "evil.svg", svg);
    write_file(&tmp, "evil.xml", xml);
    write_file(&tmp, "evil.xhtml", xhtml);
    write_file(&tmp, "img.png", png);
    write_file(&tmp, "doc.pdf", pdf);
    let app = make_app(&tmp, true);

    for (path, mime_prefix, content) in [
        ("evil.html", "text/html", html.as_slice()),
        ("evil.svg", "image/svg+xml", svg.as_slice()),
        ("evil.xml", "application/xml", xml.as_slice()),
        ("evil.xhtml", "application/xhtml+xml", xhtml.as_slice()),
    ] {
        for (label, resp) in [
            ("preview", app.handle_preview(&req("GET", &format!("path={path}")))),
            ("thumb", app.handle_thumb(&req("GET", &format!("path={path}")))),
        ] {
            assert_eq!(resp.status, 200, "{label} {path}");
            assert!(
                resp.content_type.starts_with(mime_prefix),
                "{label} {path} ct={}",
                resp.content_type
            );
            let cd = resp.headers.get("content-disposition").unwrap();
            assert!(
                cd.starts_with("attachment;"),
                "{label} {path} cd={cd}"
            );
            assert_eq!(
                resp.headers
                    .get("x-content-type-options")
                    .map(String::as_str),
                Some("nosniff"),
                "{label} {path}"
            );
            assert_eq!(
                resp.headers
                    .get("content-security-policy")
                    .map(String::as_str),
                Some("sandbox"),
                "{label} {path}"
            );
            assert_eq!(
                resp.headers.get("cache-control").map(String::as_str),
                Some("private, max-age=60"),
                "{label} {path}"
            );
            assert_eq!(body_bytes(resp), content, "{label} {path}");
        }
    }

    for (path, mime_prefix, content) in [
        ("img.png", "image/png", png.as_slice()),
        ("doc.pdf", "application/pdf", pdf.as_slice()),
    ] {
        for (label, resp) in [
            ("preview", app.handle_preview(&req("GET", &format!("path={path}")))),
            ("thumb", app.handle_thumb(&req("GET", &format!("path={path}")))),
        ] {
            assert_eq!(resp.status, 200, "{label} {path}");
            assert!(resp.content_type.starts_with(mime_prefix));
            let cd = resp.headers.get("content-disposition").unwrap();
            assert!(cd.starts_with("inline;"), "{label} {path} cd={cd}");
            assert_eq!(
                resp.headers
                    .get("x-content-type-options")
                    .map(String::as_str),
                Some("nosniff")
            );
            assert_eq!(
                resp.headers
                    .get("content-security-policy")
                    .map(String::as_str),
                Some("sandbox")
            );
            assert_eq!(
                resp.headers.get("cache-control").map(String::as_str),
                Some("private, max-age=60")
            );
            assert_eq!(body_bytes(resp), content, "{label} {path}");
        }
    }
}

#[test]
fn preview_supports_ranges() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "note.txt", b"abcdefghij");
    let app = make_app(&tmp, true);
    let resp = app.handle_preview(&req_with_headers(
        "GET",
        "path=note.txt",
        &[("range", "bytes=1-3")],
    ));
    assert_eq!(resp.status, 206);
    assert_eq!(
        resp.headers.get("content-range").map(String::as_str),
        Some("bytes 1-3/10")
    );
    assert_eq!(
        resp.headers.get("cache-control").map(String::as_str),
        Some("private, max-age=60")
    );
    assert_eq!(body_bytes(resp), b"bcd");
}

#[test]
fn content_disposition_escapes_filename_headers() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    let weird = "evil\"quote\r\nX-Injected: yes-é.txt";
    let query = format!("name={}", bytehive_core::http::urlencoded(weird));
    let resp = app.handle_upload(&req_body("POST", &query, b"payload".to_vec()));
    assert_eq!(
        resp.status,
        200,
        "upload failed: {}",
        String::from_utf8_lossy(&resp.body)
    );
    assert_eq!(body_json(&resp)["path"], weird);
    assert!(tmp.path().join(weird).is_file());

    // Download with a hostile filename yields an ASCII-only header.
    let path_q = format!("path={}", bytehive_core::http::urlencoded(weird));
    let resp = app.handle_download(&req("GET", &path_q));
    assert_eq!(resp.status, 200);
    let cd = resp.headers.get("content-disposition").unwrap();
    assert!(cd.is_ascii(), "disposition not ascii: {cd:?}");
    assert!(!cd.contains('\r') && !cd.contains('\n'), "cd={cd:?}");
    assert!(cd.starts_with("attachment; filename=\""));
    assert!(cd.contains("filename*=UTF-8''"));
    assert_eq!(body_bytes(resp), b"payload");

    // Share access uses the same escaped header.
    insert_share(&app, "weirdtok", weird, None);
    let resp = app.handle_share_access(&req("GET", ""), "weirdtok");
    assert_eq!(resp.status, 200);
    let cd = resp.headers.get("content-disposition").unwrap();
    assert!(cd.is_ascii());
    assert!(!cd.contains('\r') && !cd.contains('\n'));
    assert!(cd.starts_with("attachment;"));
    assert!(cd.contains("filename*=UTF-8''"));
    assert_eq!(body_bytes(resp), b"payload");

    // Zip filename from a hostile directory name is escaped too.
    let dirname = "zip\"dir\r\né";
    std::fs::create_dir(tmp.path().join(dirname)).unwrap();
    std::fs::write(tmp.path().join(dirname).join("inner.txt"), b"inner").unwrap();
    let q = format!("path={}", bytehive_core::http::urlencoded(dirname));
    let resp = app.handle_download(&req("GET", &q));
    assert_eq!(resp.status, 200);
    let cd = resp.headers.get("content-disposition").unwrap();
    assert!(cd.is_ascii(), "zip disposition not ascii: {cd:?}");
    assert!(!cd.contains('\r') && !cd.contains('\n'));
    assert!(cd.contains("filename*=UTF-8''"));
    let body = body_bytes(resp);
    assert!(!body.is_empty());
    assert!(zip_names(&body).iter().any(|n| n == "inner.txt"));
}

#[test]
fn non_ascii_and_malformed_query_names_roundtrip() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);

    // UTF-8 percent-encoded upload name -> real é.txt file.
    let resp = app.handle_upload(&req_body(
        "POST",
        "name=%C3%A9.txt",
        b"utf8 content".to_vec(),
    ));
    assert_eq!(resp.status, 200);
    assert_eq!(body_json(&resp)["path"], "é.txt");
    assert_eq!(
        std::fs::read(tmp.path().join("é.txt")).unwrap(),
        b"utf8 content"
    );

    // Listing reports the decoded name.
    let ls = body_json(&app.handle_ls(&req("GET", "")));
    assert!(ls["entries"]
        .as_array()
        .unwrap()
        .iter()
        .any(|e| e["name"] == "é.txt"));

    // Download/read roundtrip with the encoded name.
    let resp = app.handle_download(&req("GET", "path=%C3%A9.txt"));
    assert_eq!(resp.status, 200);
    assert_eq!(body_bytes(resp), b"utf8 content");

    // Literal '+' in query values still means space.
    let resp = app.handle_upload(&req_body(
        "POST",
        "name=plus+name.txt",
        b"space".to_vec(),
    ));
    assert_eq!(resp.status, 200);
    assert_eq!(body_json(&resp)["path"], "plus name.txt");
    assert!(tmp.path().join("plus name.txt").is_file());

    // Encoded %2B stays a literal plus in the filename.
    let resp = app.handle_upload(&req_body(
        "POST",
        "name=lit%2Bplus.txt",
        b"plus".to_vec(),
    ));
    assert_eq!(resp.status, 200);
    assert_eq!(body_json(&resp)["path"], "lit+plus.txt");
    assert!(tmp.path().join("lit+plus.txt").is_file());

    // Malformed percent escapes are preserved verbatim.
    let resp = app.handle_upload(&req_body(
        "POST",
        "name=bad%zz.txt",
        b"percent".to_vec(),
    ));
    assert_eq!(resp.status, 200);
    assert_eq!(body_json(&resp)["path"], "bad%zz.txt");
    assert!(tmp.path().join("bad%zz.txt").is_file());
    let resp = app.handle_download(&req("GET", "path=bad%25zz.txt"));
    assert_eq!(resp.status, 200);
    assert_eq!(body_bytes(resp), b"percent");
}

#[test]
fn upload_overwrite_allowed_trashes_old_file() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "existing.txt", b"old content");
    let app = make_app(&tmp, true);

    let resp = app.handle_upload(&req_body(
        "POST",
        "name=existing.txt",
        b"new content".to_vec(),
    ));
    assert_eq!(resp.status, 200);
    let j = body_json(&resp);
    assert_eq!(j["ok"], true);
    assert_eq!(j["path"], "existing.txt");
    assert_eq!(j["size"], 11);
    assert_eq!(
        std::fs::read(tmp.path().join("existing.txt")).unwrap(),
        b"new content"
    );

    // Old file is in the trash index and its payload is preserved.
    let list = body_json(&app.handle_trash_list(&req("GET", "")));
    let entries = list["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["original_path"], "existing.txt");
    assert_eq!(entries[0]["deleted_by"], "filebrowser");
    let index: Value = serde_json::from_slice(
        &std::fs::read(tmp.path().join(".bh_filesync/trash/index.json")).unwrap(),
    )
    .unwrap();
    let entry = &index.as_array().unwrap()[0];
    assert_eq!(entry["original_path"], "existing.txt");
    let trash_rel = entry["trash_rel_path"].as_str().unwrap();
    assert_eq!(
        std::fs::read(tmp.path().join(".bh_filesync/trash").join(trash_rel)).unwrap(),
        b"old content"
    );
}

#[test]
fn upload_overwrite_disabled_and_directory_conflict() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "existing.txt", b"old content");
    std::fs::create_dir(tmp.path().join("adir")).unwrap();
    write_file(&tmp, "adir/child.txt", b"child");
    let app = make_app(&tmp, false);

    // Overwrite disabled -> 409 and existing file untouched.
    let resp = app.handle_upload(&req_body(
        "POST",
        "name=existing.txt",
        b"new content".to_vec(),
    ));
    assert_eq!(resp.status, 409);
    assert_eq!(
        std::fs::read(tmp.path().join("existing.txt")).unwrap(),
        b"old content"
    );
    let list = body_json(&app.handle_trash_list(&req("GET", "")));
    assert!(list["entries"].as_array().unwrap().is_empty());

    // Directory destination -> 409, directory untouched.
    let resp = app.handle_upload(&req_body("POST", "name=adir", b"data".to_vec()));
    assert_eq!(resp.status, 409);
    assert_eq!(
        std::fs::read(tmp.path().join("adir/child.txt")).unwrap(),
        b"child"
    );

    // Normal upload of a new file still works with allow_delete disabled.
    let resp = app.handle_upload(&req_body("POST", "name=new.txt", b"fresh".to_vec()));
    assert_eq!(resp.status, 200);
    assert_eq!(
        std::fs::read(tmp.path().join("new.txt")).unwrap(),
        b"fresh"
    );
}

#[test]
fn upload_trash_failure_preserves_existing_file() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "keep.txt", b"important");
    std::fs::create_dir_all(tmp.path().join(".bh_filesync")).unwrap();
    // A regular file where the trash directory should be blocks trash moves.
    std::fs::write(tmp.path().join(".bh_filesync/trash"), b"blocked").unwrap();
    let app = make_app(&tmp, true);

    let resp = app.handle_upload(&req_body(
        "POST",
        "name=keep.txt",
        b"replacement".to_vec(),
    ));
    assert_eq!(resp.status, 500);
    assert_eq!(
        std::fs::read(tmp.path().join("keep.txt")).unwrap(),
        b"important",
        "failed trash move must leave the original untouched"
    );
}

#[test]
fn rename_conflicts_return_409_and_leave_files_unchanged() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "a.txt", b"A");
    write_file(&tmp, "c.txt", b"C");
    std::fs::create_dir(tmp.path().join("d1")).unwrap();
    write_file(&tmp, "d1/inside.txt", b"inside");
    std::fs::create_dir(tmp.path().join("d2")).unwrap();
    write_file(&tmp, "d2/existing.txt", b"existing");
    let app = make_app(&tmp, true);

    // File onto existing file -> 409, both unchanged.
    let resp = app.handle_rename(&req_body(
        "POST",
        "",
        json_body(serde_json::json!({"from": "a.txt", "to": "c.txt"})),
    ));
    assert_eq!(resp.status, 409);
    assert_eq!(std::fs::read(tmp.path().join("a.txt")).unwrap(), b"A");
    assert_eq!(std::fs::read(tmp.path().join("c.txt")).unwrap(), b"C");

    // Directory onto existing directory -> 409, both unchanged.
    let resp = app.handle_rename(&req_body(
        "POST",
        "",
        json_body(serde_json::json!({"from": "d1", "to": "d2"})),
    ));
    assert_eq!(resp.status, 409);
    assert_eq!(
        std::fs::read(tmp.path().join("d1/inside.txt")).unwrap(),
        b"inside"
    );
    assert_eq!(
        std::fs::read(tmp.path().join("d2/existing.txt")).unwrap(),
        b"existing"
    );

    // File onto existing directory -> 409.
    let resp = app.handle_rename(&req_body(
        "POST",
        "",
        json_body(serde_json::json!({"from": "a.txt", "to": "d2"})),
    ));
    assert_eq!(resp.status, 409);
    assert_eq!(std::fs::read(tmp.path().join("a.txt")).unwrap(), b"A");
    assert!(tmp.path().join("d2/existing.txt").is_file());

    // Successful rename still works and does not create trash entries.
    let resp = app.handle_rename(&req_body(
        "POST",
        "",
        json_body(serde_json::json!({"from": "a.txt", "to": "b.txt"})),
    ));
    assert_eq!(resp.status, 200);
    assert!(!tmp.path().join("a.txt").exists());
    assert_eq!(std::fs::read(tmp.path().join("b.txt")).unwrap(), b"A");
    let list = body_json(&app.handle_trash_list(&req("GET", "")));
    assert!(list["entries"].as_array().unwrap().is_empty());
}

#[test]
fn copy_large_file_roundtrip() {
    let tmp = TempDir::new().unwrap();
    let data: Vec<u8> = (0..(1024 * 1024 + 37)).map(|i| (i % 251) as u8).collect();
    write_file(&tmp, "big.bin", &data);
    let app = make_app(&tmp, true);
    let resp = app.handle_copy(&req_body(
        "POST",
        "",
        json_body(serde_json::json!({"from": "big.bin", "to": "copy.bin"})),
    ));
    assert_eq!(resp.status, 200);
    assert_eq!(body_json(&resp)["ok"], true);
    let copied = std::fs::read(tmp.path().join("copy.bin")).unwrap();
    assert_eq!(copied.len(), data.len());
    assert_eq!(copied, data);
    assert_eq!(std::fs::read(tmp.path().join("big.bin")).unwrap(), data);
}

// ---- editor safety: content hashes, optimistic concurrency, binary files ----

#[test]
fn read_returns_content_hash_and_binary_null_content() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "note.txt", b"hello world");
    write_file(&tmp, "latin.txt", &[0xff, 0xfe, b'a']);
    let app = make_app(&tmp, true);

    let j = body_json(&app.handle_read(&req("GET", "path=note.txt")));
    assert_eq!(j["content"], "hello world");
    assert_eq!(j["is_binary"], false);
    assert_eq!(
        j["hash"],
        bytehive_filebrowser::crypto::content_hash(b"hello world")
    );

    let j = body_json(&app.handle_read(&req("GET", "path=latin.txt")));
    assert_eq!(j["is_binary"], true);
    assert!(j["content"].is_null());
    assert_eq!(
        j["hash"],
        bytehive_filebrowser::crypto::content_hash(&[0xff, 0xfe, b'a'])
    );
}

#[test]
fn editor_write_requires_matching_base_hash_and_handles_conflicts() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "note.txt", b"hello");
    let app = make_app(&tmp, true);

    let read = body_json(&app.handle_read(&req("GET", "path=note.txt")));
    let hash1 = read["hash"].as_str().unwrap().to_string();
    assert_eq!(hash1, bytehive_filebrowser::crypto::content_hash(b"hello"));

    // Trimmed / case-insensitive matching base hash succeeds and returns the
    // new hash.
    let resp = app.handle_write(&req_body(
        "POST",
        "",
        json_body(serde_json::json!({
            "path": "note.txt",
            "content": "hello2",
            "base_hash": format!("  {}  ", hash1.to_uppercase())
        })),
    ));
    assert_eq!(resp.status, 200, "body: {}", body_text(&resp));
    let j = body_json(&resp);
    assert_eq!(j["ok"], true);
    assert_eq!(j["path"], "note.txt");
    assert_eq!(j["size"], 6);
    let hash2 = j["hash"].as_str().unwrap().to_string();
    assert_eq!(hash2, bytehive_filebrowser::crypto::content_hash(b"hello2"));
    assert_eq!(std::fs::read(tmp.path().join("note.txt")).unwrap(), b"hello2");

    // Missing base hash -> 409 with current content/hash, file untouched.
    let resp = app.handle_write(&req_body(
        "POST",
        "",
        json_body(serde_json::json!({"path": "note.txt", "content": "x"})),
    ));
    assert_eq!(resp.status, 409);
    let j = body_json(&resp);
    assert_eq!(j["error"], "conflict");
    assert_eq!(j["code"], "missing_base_hash");
    assert_eq!(j["current_hash"], hash2);
    assert_eq!(j["current_content"], "hello2");
    assert_eq!(j["current_size"], 6);
    assert_eq!(j["is_binary"], false);
    assert_eq!(std::fs::read(tmp.path().join("note.txt")).unwrap(), b"hello2");

    // Wrong base hash -> 409 hash_mismatch with current content/hash.
    let resp = app.handle_write(&req_body(
        "POST",
        "",
        json_body(serde_json::json!({
            "path": "note.txt",
            "content": "x",
            "base_hash": bytehive_filebrowser::crypto::content_hash(b"other")
        })),
    ));
    assert_eq!(resp.status, 409);
    let j = body_json(&resp);
    assert_eq!(j["error"], "conflict");
    assert_eq!(j["code"], "hash_mismatch");
    assert_eq!(j["current_hash"], hash2);
    assert_eq!(j["current_content"], "hello2");
    assert_eq!(j["current_size"], 6);
    assert_eq!(std::fs::read(tmp.path().join("note.txt")).unwrap(), b"hello2");

    // Stale base hash after another successful save.
    let resp = app.handle_write(&req_body(
        "POST",
        "",
        json_body(serde_json::json!({
            "path": "note.txt",
            "content": "v3",
            "base_hash": hash2
        })),
    ));
    assert_eq!(resp.status, 200);
    let hash3 = body_json(&resp)["hash"].as_str().unwrap().to_string();
    assert_eq!(hash3, bytehive_filebrowser::crypto::content_hash(b"v3"));
    let resp = app.handle_write(&req_body(
        "POST",
        "",
        json_body(serde_json::json!({
            "path": "note.txt",
            "content": "stale",
            "base_hash": hash2
        })),
    ));
    assert_eq!(resp.status, 409);
    let j = body_json(&resp);
    assert_eq!(j["code"], "hash_mismatch");
    assert_eq!(j["current_hash"], hash3);
    assert_eq!(j["current_content"], "v3");
    assert_eq!(std::fs::read(tmp.path().join("note.txt")).unwrap(), b"v3");

    // Missing destination with a base hash -> 409 file_deleted.
    let resp = app.handle_write(&req_body(
        "POST",
        "",
        json_body(serde_json::json!({
            "path": "new.txt",
            "content": "new",
            "base_hash": hash3
        })),
    ));
    assert_eq!(resp.status, 409);
    let j = body_json(&resp);
    assert_eq!(j["error"], "conflict");
    assert_eq!(j["code"], "file_deleted");
    assert!(j["current_hash"].is_null());
    assert_eq!(j["current_size"], 0);
    assert_eq!(j["is_binary"], false);
    assert!(!tmp.path().join("new.txt").exists());

    // New file without base hash is created and returns its hash.
    let resp = app.handle_write(&req_body(
        "POST",
        "",
        json_body(serde_json::json!({"path": "new.txt", "content": "new"})),
    ));
    assert_eq!(resp.status, 200);
    let j = body_json(&resp);
    assert_eq!(j["hash"], bytehive_filebrowser::crypto::content_hash(b"new"));
    assert_eq!(std::fs::read(tmp.path().join("new.txt")).unwrap(), b"new");

    // Existing directory -> 409.
    make_subdir(&tmp, "adir");
    let resp = app.handle_write(&req_body(
        "POST",
        "",
        json_body(serde_json::json!({"path": "adir", "content": "nope"})),
    ));
    assert_eq!(resp.status, 409);
    assert!(tmp.path().join("adir").is_dir());
}

#[test]
fn editor_write_rejects_binary_file_even_with_force() {
    let tmp = TempDir::new().unwrap();
    let bytes = [0xff, 0xfe, b'a'];
    write_file(&tmp, "latin.txt", &bytes);
    write_file(&tmp, "blob.bin", &bytes);
    let app = make_app(&tmp, true);
    let expected_hash = bytehive_filebrowser::crypto::content_hash(&bytes);

    for rel in ["latin.txt", "blob.bin"] {
        let resp = app.handle_write(&req_body(
            "POST",
            "",
            json_body(serde_json::json!({
                "path": rel,
                "content": "overwrite",
                "force": true,
                "base_hash": expected_hash
            })),
        ));
        assert_eq!(resp.status, 409, "{rel}");
        let j = body_json(&resp);
        assert_eq!(j["error"], "conflict", "{rel}");
        assert_eq!(j["code"], "binary_read_only", "{rel}");
        assert_eq!(j["current_hash"], expected_hash, "{rel}");
        assert_eq!(j["current_size"], 3, "{rel}");
        assert_eq!(j["is_binary"], true, "{rel}");
        assert!(j.get("current_content").is_none(), "{rel}: {j}");
        assert_eq!(std::fs::read(tmp.path().join(rel)).unwrap(), bytes, "{rel}");
    }
}

#[test]
fn editor_concurrent_saves_with_same_base_hash_one_wins() {
    use std::sync::Barrier;

    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "race.txt", b"start");
    let app = make_app(&tmp, true);
    let base = bytehive_filebrowser::crypto::content_hash(b"start");
    let barrier = std::sync::Arc::new(Barrier::new(3));

    let mut handles = Vec::new();
    for i in 0..2 {
        let app = std::sync::Arc::clone(&app);
        let barrier = std::sync::Arc::clone(&barrier);
        let base = base.clone();
        let content = format!("writer-{i}");
        handles.push(std::thread::spawn(move || {
            let body = json_body(serde_json::json!({
                "path": "race.txt",
                "content": content,
                "base_hash": base
            }));
            let r = req_body("POST", "", body);
            barrier.wait();
            let resp = app.handle_write(&r);
            (
                resp.status,
                body_json(&resp),
                content,
            )
        }));
    }
    barrier.wait();
    let results: Vec<(u16, Value, String)> = handles
        .into_iter()
        .map(|h| h.join().unwrap())
        .collect();
    let mut statuses: Vec<u16> = results.iter().map(|(s, _, _)| *s).collect();
    statuses.sort();
    assert_eq!(statuses, vec![200, 409], "results: {results:?}");
    let winner = results.iter().find(|(s, _, _)| *s == 200).unwrap();
    let loser = results.iter().find(|(s, _, _)| *s == 409).unwrap();
    let winner_hash = bytehive_filebrowser::crypto::content_hash(winner.2.as_bytes());
    assert_eq!(winner.1["hash"], winner_hash);
    assert_eq!(std::fs::read(tmp.path().join("race.txt")).unwrap(), winner.2.as_bytes());
    assert_eq!(loser.1["error"], "conflict");
    assert_eq!(loser.1["code"], "hash_mismatch");
    assert_eq!(loser.1["current_hash"], winner_hash);
    assert_eq!(loser.1["current_content"], winner.2);
    assert_eq!(loser.1["current_size"], winner.2.len());
}

#[test]
fn upload_rejects_reserved_bh_filesync_name() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    for query in ["name=.bh_filesync", "dir=sub&name=.bh_filesync"] {
        let resp = app.handle_upload(&req_body("POST", query, b"x".to_vec()));
        assert!(
            resp.status == 400 || resp.status == 409,
            "{query}: status {} body {}",
            resp.status,
            body_text(&resp)
        );
        assert!(!tmp.path().join(".bh_filesync").is_file());
        assert!(!tmp.path().join(".bh_filesync").exists());
        assert!(!tmp.path().join("sub/.bh_filesync").exists());
    }
    // Normal upload still works afterward.
    let resp = app.handle_upload(&req_body("POST", "name=ok.txt", b"ok".to_vec()));
    assert_eq!(resp.status, 200, "{}", body_text(&resp));
    assert_eq!(std::fs::read(tmp.path().join("ok.txt")).unwrap(), b"ok");
}

#[test]
fn editor_conflict_streams_large_files_and_checks_utf8_across_chunks() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);

    // Large valid UTF-8 text (> 2 MiB): hash/size computed without keeping
    // current_content in the conflict response.
    let big_len = 2 * 1024 * 1024 + 123;
    let big = vec![b'a'; big_len];
    write_file(&tmp, "big.txt", &big);
    let resp = app.handle_write(&req_body(
        "POST",
        "",
        json_body(serde_json::json!({
            "path": "big.txt",
            "content": "replacement",
            "base_hash": "deadbeef"
        })),
    ));
    assert_eq!(resp.status, 409, "{}", body_text(&resp));
    let j = body_json(&resp);
    assert_eq!(j["code"], "hash_mismatch");
    assert_eq!(j["is_binary"], false);
    assert_eq!(j["current_size"], big_len as u64);
    assert_eq!(
        j["current_hash"],
        bytehive_filebrowser::crypto::content_hash(&big)
    );
    assert!(j.get("current_content").is_none(), "large content leaked: {j}");

    // Large binary: streaming UTF-8 validation still detects invalid bytes.
    let big_bin = vec![0xffu8; big_len];
    write_file(&tmp, "big.bin", &big_bin);
    let resp = app.handle_write(&req_body(
        "POST",
        "",
        json_body(serde_json::json!({
            "path": "big.bin",
            "content": "replacement",
            "base_hash": bytehive_filebrowser::crypto::content_hash(&big_bin),
            "force": true
        })),
    ));
    assert_eq!(resp.status, 409, "{}", body_text(&resp));
    let j = body_json(&resp);
    assert_eq!(j["code"], "binary_read_only");
    assert_eq!(j["is_binary"], true);
    assert_eq!(j["current_size"], big_bin.len() as u64);
    assert_eq!(
        j["current_hash"],
        bytehive_filebrowser::crypto::content_hash(&big_bin)
    );
    assert!(j.get("current_content").is_none(), "binary leaked: {j}");

    // Multi-byte UTF-8 character straddling the 64 KiB read boundary must
    // stay valid (is_binary=false) and be retained as current_content.
    let mut split = vec![b'a'; 64 * 1024 - 1];
    split.extend_from_slice("é".as_bytes());
    split.extend_from_slice(b"tail");
    write_file(&tmp, "split.txt", &split);
    let expected_text = std::str::from_utf8(&split).unwrap().to_string();
    let resp = app.handle_write(&req_body(
        "POST",
        "",
        json_body(serde_json::json!({
            "path": "split.txt",
            "content": "replacement",
            "base_hash": "deadbeef"
        })),
    ));
    assert_eq!(resp.status, 409, "{}", body_text(&resp));
    let j = body_json(&resp);
    assert_eq!(j["code"], "hash_mismatch");
    assert_eq!(j["is_binary"], false);
    assert_eq!(j["current_content"], expected_text);
    assert_eq!(j["current_size"], split.len() as u64);
    assert_eq!(
        j["current_hash"],
        bytehive_filebrowser::crypto::content_hash(&split)
    );
}

fn form_post(token: &str, content_type: Option<&str>, body: &str) -> HttpRequest {
    let mut r = req_body("POST", "", body.as_bytes().to_vec());
    r.path = format!("/s/{token}");
    r.auth = None;
    if let Some(ct) = content_type {
        r.headers.insert("content-type".into(), ct.into());
    }
    r
}

#[test]
fn share_access_password_accepts_form_urlencoded_posts() {
    let tmp = TempDir::new().unwrap();
    write_file(&tmp, "sec.txt", b"FORM_SECRET_CONTENT");
    let app = make_app(&tmp, true);
    insert_share(&app, "formtok", "sec.txt", Some("p@ss word"));

    // Form post with percent + plus decoding unlocks the share.
    let resp = app.handle_share_access(
        &form_post(
            "formtok",
            Some("application/x-www-form-urlencoded"),
            "password=p%40ss+word",
        ),
        "formtok",
    );
    assert_eq!(resp.status, 200, "{}", body_text(&resp));
    assert_eq!(body_bytes(resp), b"FORM_SECRET_CONTENT");

    // Form post without a content-type header also works via fallback.
    insert_share(&app, "formtok2", "sec.txt", Some("pw123"));
    let resp = app.handle_share_access(
        &form_post("formtok2", None, "password=pw123"),
        "formtok2",
    );
    assert_eq!(resp.status, 200, "{}", body_text(&resp));
    assert_eq!(body_bytes(resp), b"FORM_SECRET_CONTENT");

    // Failed form attempts increment the limiter.
    insert_share(&app, "formlimit", "sec.txt", Some("pw123"));
    for _ in 0..5 {
        let resp = app.handle_share_access(
            &form_post(
                "formlimit",
                Some("application/x-www-form-urlencoded"),
                "password=wrong",
            ),
            "formlimit",
        );
        assert_eq!(resp.status, 200);
        assert!(body_text(&resp).contains("Incorrect password"));
    }
    let resp = app.handle_share_access(
        &form_post(
            "formlimit",
            Some("application/x-www-form-urlencoded"),
            "password=pw123",
        ),
        "formlimit",
    );
    assert_eq!(resp.status, 429, "{}", body_text(&resp));
}

#[test]
fn editor_save_racing_upload_overwrite_never_overwrites_upload() {
    let tmp = TempDir::new().unwrap();
    let app = make_app(&tmp, true);
    let root = tmp.path().to_path_buf();
    let upload_payload = b"upload-payload".to_vec();
    for iteration in 0..20 {
        std::fs::write(root.join("race.txt"), b"start").unwrap();
        let base = bytehive_filebrowser::crypto::content_hash(b"start");
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(3));
        let editor_app = std::sync::Arc::clone(&app);
        let editor_barrier = std::sync::Arc::clone(&barrier);
        let editor_content = format!("editor-{iteration}");
        let editor = std::thread::spawn(move || {
            let body = json_body(serde_json::json!({
                "path": "race.txt",
                "content": editor_content,
                "base_hash": base
            }));
            let r = req_body("POST", "", body);
            editor_barrier.wait();
            editor_app.handle_write(&r).status
        });
        let upload_app = std::sync::Arc::clone(&app);
        let upload_barrier = std::sync::Arc::clone(&barrier);
        let upload_body = upload_payload.clone();
        let upload = std::thread::spawn(move || {
            let r = req_body("POST", "name=race.txt", upload_body);
            upload_barrier.wait();
            upload_app.handle_upload(&r).status
        });
        barrier.wait();
        let editor_status = editor.join().unwrap();
        let upload_status = upload.join().unwrap();
        assert_eq!(upload_status, 200, "iteration {iteration}");
        assert!(
            editor_status == 200 || editor_status == 409,
            "iteration {iteration}: editor status {editor_status}"
        );
        assert_eq!(
            std::fs::read(root.join("race.txt")).unwrap(),
            upload_payload,
            "iteration {iteration}: editor={editor_status} upload={upload_status}"
        );
    }
}
