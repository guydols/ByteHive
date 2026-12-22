#![cfg(test)]

use bytehive_core::app::{App, AppContext, AppManifest};
use bytehive_core::config::{FrameworkConfig, FrameworkSection};
use bytehive_core::error::CoreError;
use bytehive_core::http::ApiServerHandle;
use bytehive_core::users::{UserEntry, UserStore};
use bytehive_core::{
    ApiServer, AppRegistry, Auth, MessageBus, ShareStore,
};
use serde_json::{json, Value};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

struct MockNavApp {
    name: &'static str,
    version: &'static str,
    description: &'static str,
    nav_label: &'static str,
    nav_icon: &'static str,
    ui_prefix: Option<&'static str>,
    show_in_nav: bool,
}

impl App for MockNavApp {
    fn manifest(&self) -> AppManifest {
        AppManifest {
            name: self.name,
            version: self.version,
            description: self.description,
            http_prefix: None,
            ui_prefix: self.ui_prefix,
            nav_label: self.nav_label,
            nav_icon: self.nav_icon,
            show_in_nav: self.show_in_nav,
            subscriptions: &[],
            publishes: &[],
        }
    }

    fn start(&self, _ctx: AppContext) -> Result<(), CoreError> {
        Ok(())
    }

    fn stop(&self) {}
}

struct Harness {
    base: String,
    handle: Option<ApiServerHandle>,
    _tmp: tempfile::TempDir,
    config_path: PathBuf,
}

impl Drop for Harness {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.shutdown();
        }
    }
}

const INITIAL_CONFIG: &str = r#"# top-level comment
[framework]
# framework comment
http_addr = "127.0.0.1:9000"
http_token = "existing-token"
web_root = ""
log_level = "info"

# keep this app section
[apps.mock]
theme = "dark"

# trailing comment
"#;

fn start_harness(initial_config: &str) -> Harness {
    let tmp = tempfile::tempdir().expect("tempdir");
    let config_path = tmp.path().join("config.toml");
    std::fs::write(&config_path, initial_config).expect("write config");

    let users = UserStore::empty();
    users.complete_setup("adminpass123").unwrap();
    users
        .add_user(UserEntry {
            username: "bob".into(),
            password_hash: UserStore::hash_password("bobpass123"),
            display_name: "Bob".into(),
        })
        .unwrap();
    users.add_member_to_group("user", "bob").unwrap();

    let config = Arc::new(FrameworkConfig::default());
    let shares = ShareStore::from_config(&config, None);
    let bus = MessageBus::new();
    let registry = AppRegistry::new(
        bus.clone(),
        config,
        users.clone(),
        config_path.clone(),
        shares.clone(),
    );
    registry
        .register(Arc::new(MockNavApp {
            name: "filebrowser",
            version: "1.0.0",
            description: "Web file manager — browse, upload, download, share",
            nav_label: "Files",
            nav_icon: "folder",
            ui_prefix: Some("/apps/filebrowser"),
            show_in_nav: true,
        }))
        .unwrap();
    registry
        .register(Arc::new(MockNavApp {
            name: "notes",
            version: "1.0.0",
            description: "Markdown notes",
            nav_label: "Notes",
            nav_icon: "note",
            ui_prefix: Some("/apps/notes"),
            show_in_nav: true,
        }))
        .unwrap();
    // Excluded: hidden from nav.
    registry
        .register(Arc::new(MockNavApp {
            name: "filesync",
            version: "1.0.0",
            description: "Sync engine",
            nav_label: "FileSync",
            nav_icon: "sync",
            ui_prefix: Some("/apps/filesync"),
            show_in_nav: false,
        }))
        .unwrap();
    // Excluded: no UI prefix even though shown in nav metadata.
    registry
        .register(Arc::new(MockNavApp {
            name: "headless",
            version: "1.0.0",
            description: "No UI",
            nav_label: "Headless",
            nav_icon: "x",
            ui_prefix: None,
            show_in_nav: true,
        }))
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let server = ApiServer::new(
        addr.clone(),
        registry,
        bus,
        Arc::new(Auth::new("secret")),
        users,
        shares,
        "",
    );
    let handle = server.start_with_listener_shutdown(listener).unwrap();
    Harness {
        base: format!("http://{addr}"),
        handle: Some(handle),
        _tmp: tmp,
        config_path,
    }
}

impl Harness {
    fn client(&self) -> reqwest::Client {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap()
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base, path)
    }
}

async fn login(client: &reqwest::Client, h: &Harness, username: &str, password: &str) -> String {
    let resp = client
        .post(h.url("/api/auth/login"))
        .json(&json!({"username": username, "password": password}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "login failed for {username}");
    resp.headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string()
}

async fn json_body(resp: reqwest::Response) -> Value {
    resp.json().await.unwrap()
}

// ───────────────────────────────────────────────────────────────────────────
// GET /api/auth/me/apps
// ───────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn me_apps_requires_authentication() {
    let h = start_harness(INITIAL_CONFIG);
    let c = h.client();
    let resp = c.get(h.url("/api/auth/me/apps")).send().await.unwrap();
    assert_eq!(resp.status(), 401);
}

#[tokio::test]
async fn me_apps_returns_nav_web_apps_for_normal_user_and_admin() {
    let h = start_harness(INITIAL_CONFIG);
    let c = h.client();

    let bob_cookie = login(&c, &h, "bob", "bobpass123").await;
    let resp = c
        .get(h.url("/api/auth/me/apps"))
        .header("cookie", &bob_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let raw = resp.text().await.unwrap();
    assert!(!raw.contains("config_toml"), "{raw}");
    assert!(!raw.contains("existing-token"), "{raw}");
    let body: Value = serde_json::from_str(&raw).unwrap();
    let names: Vec<&str> = body["apps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["filebrowser", "notes"], "body={body}");
    for app in body["apps"].as_array().unwrap() {
        let obj = app.as_object().unwrap();
        for expected in [
            "name",
            "version",
            "description",
            "nav_label",
            "nav_icon",
            "ui_prefix",
            "status",
            "status_detail",
        ] {
            assert!(obj.contains_key(expected), "missing {expected}: {obj:?}");
        }
        assert!(!obj.contains_key("config_toml"));
        assert!(!obj.contains_key("config_json"));
        assert!(!obj.contains_key("subscriptions"));
        assert_eq!(obj["status"], "running");
    }
    assert_eq!(body["apps"][0]["nav_label"], "Files");
    assert_eq!(body["apps"][0]["ui_prefix"], "/apps/filebrowser");
    assert_eq!(body["apps"][1]["nav_label"], "Notes");

    let admin_cookie = login(&c, &h, "admin", "adminpass123").await;
    let resp = c
        .get(h.url("/api/auth/me/apps"))
        .header("cookie", &admin_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body = json_body(resp).await;
    let names: Vec<&str> = body["apps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["filebrowser", "notes"]);
}

// ───────────────────────────────────────────────────────────────────────────
// Framework settings GET/PUT
// ───────────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn framework_config_is_admin_only() {
    let h = start_harness(INITIAL_CONFIG);
    let c = h.client();

    let resp = c
        .get(h.url("/api/core/framework/config"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 401);

    let bob_cookie = login(&c, &h, "bob", "bobpass123").await;
    let resp = c
        .get(h.url("/api/core/framework/config"))
        .header("cookie", &bob_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);

    let resp = c
        .put(h.url("/api/core/framework/config"))
        .header("cookie", &bob_cookie)
        .json(&json!({
            "http_addr": "0.0.0.0:9001",
            "web_root": "",
            "log_level": "info",
            "http_token": null
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);

    // Requested values must not have been written.
    let raw = std::fs::read_to_string(&h.config_path).unwrap();
    assert!(raw.contains("http_addr = \"127.0.0.1:9000\""), "{raw}");
}

#[tokio::test]
async fn framework_get_hides_token_and_reports_token_set() {
    let h = start_harness(INITIAL_CONFIG);
    let c = h.client();
    let admin_cookie = login(&c, &h, "admin", "adminpass123").await;

    let resp = c
        .get(h.url("/api/core/framework/config"))
        .header("cookie", &admin_cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let raw = resp.text().await.unwrap();
    assert!(!raw.contains("existing-token"), "token leaked: {raw}");
    let body: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(body["config"]["http_addr"], "127.0.0.1:9000");
    assert_eq!(body["config"]["web_root"], "");
    assert_eq!(body["config"]["log_level"], "info");
    assert_eq!(body["config"]["http_token_set"], true);
    assert!(body["config"].get("http_token").is_none());
}

#[tokio::test]
async fn framework_put_saves_values_preserves_comments_and_token_semantics() {
    let h = start_harness(INITIAL_CONFIG);
    let c = h.client();
    let admin_cookie = login(&c, &h, "admin", "adminpass123").await;

    // 1. token: null preserves existing token; whitespace trimmed.
    let resp = c
        .put(h.url("/api/core/framework/config"))
        .header("cookie", &admin_cookie)
        .json(&json!({
            "http_addr": " 0.0.0.0:9100 ",
            "web_root": " /srv/web ",
            "log_level": " debug ",
            "http_token": null
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let body = json_body(resp).await;
    assert_eq!(body["ok"], true);
    assert_eq!(body["message"], "Saved. Restart the server to apply.");

    let raw = std::fs::read_to_string(&h.config_path).unwrap();
    for keep in [
        "# top-level comment",
        "# keep this app section",
        "[apps.mock]",
        "theme = \"dark\"",
        "# trailing comment",
    ] {
        assert!(raw.contains(keep), "lost {keep:?} in:\n{raw}");
    }
    let parsed = FrameworkConfig::from_toml(&raw).unwrap();
    assert_eq!(parsed.framework.http_addr, "0.0.0.0:9100");
    assert_eq!(parsed.framework.web_root, "/srv/web");
    assert_eq!(parsed.framework.log_level, "debug");
    assert_eq!(parsed.framework.http_token, "existing-token");
    assert_eq!(parsed.apps["mock"]["theme"].as_str(), Some("dark"));

    let resp = c
        .get(h.url("/api/core/framework/config"))
        .header("cookie", &admin_cookie)
        .send()
        .await
        .unwrap();
    let body = json_body(resp).await;
    assert_eq!(body["config"]["http_addr"], "0.0.0.0:9100");
    assert_eq!(body["config"]["web_root"], "/srv/web");
    assert_eq!(body["config"]["log_level"], "debug");
    assert_eq!(body["config"]["http_token_set"], true);

    // 2. token omitted preserves existing token.
    let resp = c
        .put(h.url("/api/core/framework/config"))
        .header("cookie", &admin_cookie)
        .json(&json!({
            "http_addr": "0.0.0.0:9100",
            "web_root": "/srv/web",
            "log_level": "debug"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let raw = std::fs::read_to_string(&h.config_path).unwrap();
    let parsed = FrameworkConfig::from_toml(&raw).unwrap();
    assert_eq!(parsed.framework.http_token, "existing-token");

    // 3. token string sets a new token.
    let resp = c
        .put(h.url("/api/core/framework/config"))
        .header("cookie", &admin_cookie)
        .json(&json!({
            "http_addr": "0.0.0.0:9100",
            "web_root": "",
            "log_level": "warn",
            "http_token": "new-token"
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let raw = std::fs::read_to_string(&h.config_path).unwrap();
    let parsed = FrameworkConfig::from_toml(&raw).unwrap();
    assert_eq!(parsed.framework.http_token, "new-token");
    assert_eq!(parsed.framework.log_level, "warn");
    assert!(raw.contains("# top-level comment"));
    assert!(raw.contains("[apps.mock]"));

    // 4. empty string clears the token.
    let resp = c
        .put(h.url("/api/core/framework/config"))
        .header("cookie", &admin_cookie)
        .json(&json!({
            "http_addr": "0.0.0.0:9100",
            "web_root": "",
            "log_level": "warn",
            "http_token": ""
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let raw = std::fs::read_to_string(&h.config_path).unwrap();
    let parsed = FrameworkConfig::from_toml(&raw).unwrap();
    assert_eq!(parsed.framework.http_token, "");

    let resp = c
        .get(h.url("/api/core/framework/config"))
        .header("cookie", &admin_cookie)
        .send()
        .await
        .unwrap();
    let body = json_body(resp).await;
    assert_eq!(body["config"]["http_token_set"], false);
}

#[tokio::test]
async fn framework_put_rejects_invalid_values_without_modifying_config() {
    let h = start_harness(INITIAL_CONFIG);
    let c = h.client();
    let admin_cookie = login(&c, &h, "admin", "adminpass123").await;
    let before = std::fs::read_to_string(&h.config_path).unwrap();

    let invalid_bodies = [
        json!({"http_addr": "not-a-host-port", "web_root": "", "log_level": "info", "http_token": null}),
        json!({"http_addr": "127.0.0.1:0", "web_root": "", "log_level": "info", "http_token": null}),
        json!({"http_addr": "127.0.0.1:70000", "web_root": "", "log_level": "info", "http_token": null}),
        json!({"http_addr": ":9000", "web_root": "", "log_level": "info", "http_token": null}),
        json!({"http_addr": "bad host:9000", "web_root": "", "log_level": "info", "http_token": null}),
        json!({"http_addr": "http://host:9000", "web_root": "", "log_level": "info", "http_token": null}),
        json!({"http_addr": "[::1:9000", "web_root": "", "log_level": "info", "http_token": null}),
        json!({"http_addr": "127.0.0.1:9000", "web_root": "", "log_level": "verbose", "http_token": null}),
        json!({"http_addr": "127.0.0.1:9000", "web_root": "", "log_level": "INFO", "http_token": null}),
        json!({"http_addr": "127.0.0.1:9000", "web_root": "/srv/\nbad", "log_level": "info", "http_token": null}),
        json!({"http_addr": "127.0.0.1:9000", "web_root": "", "log_level": "info", "http_token": "bad\ntoken"}),
    ];

    for body in invalid_bodies {
        let resp = c
            .put(h.url("/api/core/framework/config"))
            .header("cookie", &admin_cookie)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 400, "expected 400 for {body}");
        let err = json_body(resp).await;
        assert!(err["error"].as_str().is_some(), "missing error: {err}");
        assert_eq!(
            std::fs::read_to_string(&h.config_path).unwrap(),
            before,
            "config modified by invalid body {body}"
        );
    }

    // Valid forms accepted by the validator.
    for addr in ["[::1]:9000", "localhost:65535", "example.com:443"] {
        let resp = c
            .put(h.url("/api/core/framework/config"))
            .header("cookie", &admin_cookie)
            .json(&json!({
                "http_addr": addr,
                "web_root": "",
                "log_level": "info",
                "http_token": null
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200, "expected 200 for {addr}");
    }
}

#[test]
fn framework_section_validation_helpers() {
    let valid = FrameworkSection {
        http_addr: "0.0.0.0:9000".into(),
        http_token: "secret".into(),
        web_root: "".into(),
        log_level: "info".into(),
    };
    assert!(valid.validate().is_ok());

    let mut bad = valid.clone();
    bad.log_level = "nope".into();
    assert!(bad.validate().is_err());

    let mut bad = valid.clone();
    bad.http_addr = "127.0.0.1".into();
    assert!(bad.validate().is_err());

    let mut bad = valid.clone();
    bad.http_addr = "127.0.0.1:abc".into();
    assert!(bad.validate().is_err());

    let mut bad = valid;
    bad.http_token = "line\nbreak".into();
    assert!(bad.validate().is_err());
}
