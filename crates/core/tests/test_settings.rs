#![cfg(test)]

use bytehive_core::config::FrameworkSection;
use bytehive_core::settings::{SettingsError, SettingsStore, UserSettings, UserSettingsPatch};
use bytehive_core::{
    ApiServer, AppRegistry, Auth, FrameworkConfig, MessageBus, ShareStore, UserEntry, UserStore,
};
use serde_json::json;
use std::collections::HashMap;
use std::net::TcpListener;
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use tempfile::TempDir;

fn patch(json_str: &str) -> UserSettingsPatch {
    serde_json::from_str(json_str).expect("valid patch JSON")
}

// ───────────────────────────────────────────────────────────────────────────
// Store-level tests
// ───────────────────────────────────────────────────────────────────────────

#[test]
fn defaults_for_missing_user_file() {
    let tmp = TempDir::new().unwrap();
    let store = SettingsStore::new(tmp.path());
    let s = store.get("alice").unwrap();
    assert_eq!(s, UserSettings::default());
    assert_eq!(s.theme, "dark");
    assert_eq!(s.language, "en");
    assert_eq!(s.files_view, "grid");
    assert_eq!(s.notes_default_share, "");
    assert_eq!(s.notes_default_folder, "");
    assert!(!store.user_path("alice").unwrap().exists());
}

#[test]
fn patch_partial_persists_toml_and_leaves_other_fields() {
    let tmp = TempDir::new().unwrap();
    let store = SettingsStore::new(tmp.path());
    let updated = store
        .patch(
            "alice",
            &patch(r#"{"theme":"light","notes_default_share":"Docs"}"#),
        )
        .unwrap();
    assert_eq!(updated.theme, "light");
    assert_eq!(updated.language, "en");
    assert_eq!(updated.files_view, "grid");
    assert_eq!(updated.notes_default_share, "Docs");
    assert_eq!(updated.notes_default_folder, "");

    let path = tmp.path().join("users").join("alice.toml");
    assert!(path.exists());
    let raw = std::fs::read_to_string(&path).unwrap();
    let parsed: toml::Value = toml::from_str(&raw).unwrap();
    assert_eq!(parsed["theme"].as_str(), Some("light"));
    assert_eq!(parsed["files_view"].as_str(), Some("grid"));
    assert_eq!(parsed["notes_default_share"].as_str(), Some("Docs"));

    let reloaded = store.get("alice").unwrap();
    assert_eq!(reloaded, updated);

    let updated2 = store
        .patch("alice", &patch(r#"{"files_view":"list"}"#))
        .unwrap();
    assert_eq!(updated2.theme, "light");
    assert_eq!(updated2.files_view, "list");
    assert_eq!(updated2.notes_default_share, "Docs");
}

#[test]
fn validation_errors_are_rejected_and_file_untouched() {
    let tmp = TempDir::new().unwrap();
    let store = SettingsStore::new(tmp.path());
    store
        .patch("alice", &patch(r#"{"theme":"light"}"#))
        .unwrap();
    let path = store.user_path("alice").unwrap();
    let before = std::fs::read_to_string(&path).unwrap();

    let bad_patches = [
        r#"{"theme":"neon"}"#,
        r#"{"files_view":"tiles"}"#,
        r#"{"language":""}"#,
        r#"{"language":"this-language-name-is-too-long"}"#,
        r#"{"language":"en/us"}"#,
        r#"{"notes_default_share":"a/b"}"#,
        r#"{"notes_default_share":"a\\b"}"#,
        r#"{"notes_default_folder":"a/b"}"#,
        r#"{"notes_default_folder":"a\\b"}"#,
        r#"{"notes_default_folder":".."}"#,
        r#"{"notes_default_share":".hidden"}"#,
    ];
    for (i, p) in bad_patches.iter().enumerate() {
        let res = store.patch("alice", &patch(p));
        match res {
            Ok(_) => panic!("bad patch #{i} unexpectedly succeeded: {p}"),
            Err(SettingsError::Invalid(_)) => {}
            Err(e) => panic!("bad patch #{i} wrong error: {e}"),
        }
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            before,
            "file changed after bad patch #{i}: {p}"
        );
    }

    // Long values beyond caps (64 / 255 chars) are rejected.
    let long_share = "s".repeat(65);
    let res = store.patch(
        "alice",
        &patch(&format!(r#"{{"notes_default_share":"{long_share}"}}"#)),
    );
    assert!(matches!(res, Err(SettingsError::Invalid(_))));
    let long_folder = "f".repeat(256);
    let res = store.patch(
        "alice",
        &patch(&format!(r#"{{"notes_default_folder":"{long_folder}"}}"#)),
    );
    assert!(matches!(res, Err(SettingsError::Invalid(_))));

    // Unknown JSON fields / wrong types fail during deserialization.
    assert!(serde_json::from_str::<UserSettingsPatch>(r#"{"bogus":"x"}"#).is_err());
    assert!(serde_json::from_str::<UserSettingsPatch>(r#"{"theme":123}"#).is_err());
}

#[test]
fn per_user_isolation() {
    let tmp = TempDir::new().unwrap();
    let store = SettingsStore::new(tmp.path());
    store
        .patch("alice", &patch(r#"{"theme":"light"}"#))
        .unwrap();
    store
        .patch("bob", &patch(r#"{"files_view":"list"}"#))
        .unwrap();

    let alice = store.get("alice").unwrap();
    let bob = store.get("bob").unwrap();
    assert_eq!(alice.theme, "light");
    assert_eq!(alice.files_view, "grid");
    assert_eq!(bob.theme, "dark");
    assert_eq!(bob.files_view, "list");
    assert!(tmp.path().join("users/alice.toml").exists());
    assert!(tmp.path().join("users/bob.toml").exists());
}

#[test]
fn unsafe_usernames_are_rejected() {
    let tmp = TempDir::new().unwrap();
    let store = SettingsStore::new(tmp.path());
    for name in ["", "..", "../evil", "a/b", "a\\b", "bad\0name", "x..y"] {
        assert!(
            matches!(store.get(name), Err(SettingsError::InvalidUser(_))),
            "username {name:?} must be rejected"
        );
        assert!(matches!(
            store.patch(name, &UserSettingsPatch::default()),
            Err(SettingsError::InvalidUser(_))
        ));
    }
}

#[test]
fn atomic_write_leaves_no_temp_files_and_serialises_concurrent_patches() {
    let tmp = TempDir::new().unwrap();
    let store = Arc::new(SettingsStore::new(tmp.path()));

    let mut handles = Vec::new();
    for i in 0..8 {
        let store = Arc::clone(&store);
        handles.push(thread::spawn(move || {
            for _ in 0..4 {
                if i % 2 == 0 {
                    store
                        .patch("alice", &patch(r#"{"theme":"light"}"#))
                        .unwrap();
                } else {
                    store
                        .patch("alice", &patch(r#"{"files_view":"list"}"#))
                        .unwrap();
                }
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }

    let s = store.get("alice").unwrap();
    assert_eq!(s.theme, "light");
    assert_eq!(s.files_view, "list");

    let entries: Vec<String> = std::fs::read_dir(tmp.path().join("users"))
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec!["alice.toml".to_string()]);
    let parsed: toml::Value =
        toml::from_str(&std::fs::read_to_string(tmp.path().join("users/alice.toml")).unwrap())
            .unwrap();
    assert_eq!(parsed["theme"].as_str(), Some("light"));
}

// ───────────────────────────────────────────────────────────────────────────
// HTTP tests for GET/PATCH /api/auth/me/settings
// ───────────────────────────────────────────────────────────────────────────

struct TestServer {
    addr: String,
    _handle: Option<thread::JoinHandle<()>>,
    _tmp: TempDir,
}

impl TestServer {
    fn new() -> (Self, Arc<UserStore>) {
        let tmp = TempDir::new().unwrap();
        let config_path = tmp.path().join("config.toml");
        let config = Arc::new(FrameworkConfig {
            framework: FrameworkSection {
                http_addr: "127.0.0.1:0".into(),
                http_token: String::new(),
                web_root: String::new(),
                log_level: "debug".into(),
            },
            users: vec![],
            groups: vec![],
            api_keys: vec![],
            apps: HashMap::new(),
            logging: Default::default(),
            spaces: Default::default(),
            shares: vec![],
            grants: vec![],
        });
        let users = UserStore::empty();
        users.complete_setup("password123").unwrap();
        users
            .add_user(UserEntry {
                username: "bob".into(),
                password_hash: UserStore::hash_password("bobpass123"),
                display_name: "Bob".into(),
            })
            .unwrap();
        users.add_member_to_group("user", "bob").unwrap();

        let shares = ShareStore::from_config(&config, None);
        let bus = MessageBus::new();
        let registry = AppRegistry::new(
            Arc::clone(&bus),
            config,
            Arc::clone(&users),
            config_path,
            Arc::clone(&shares),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let addr = format!("127.0.0.1:{port}");
        let server = ApiServer::new(
            addr.clone(),
            registry,
            bus,
            Arc::new(Auth::new("")),
            Arc::clone(&users),
            shares,
            "",
        );
        let handle = server.start().unwrap();
        thread::sleep(Duration::from_millis(250));
        (
            Self {
                addr,
                _handle: Some(handle),
                _tmp: tmp,
            },
            users,
        )
    }

    fn url(&self, path: &str) -> String {
        format!("http://{}{}", self.addr, path)
    }
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}

async fn login(c: &reqwest::Client, base: &str, username: &str, password: &str) -> String {
    let r = c
        .post(&format!("http://{base}/api/auth/login"))
        .json(&json!({"username": username, "password": password}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200, "login {username} failed");
    r.headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn http_settings_require_authentication() {
    let (server, _users) = TestServer::new();
    let c = client();

    let r = c
        .get(&server.url("/api/auth/me/settings"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    let r = c
        .patch(&server.url("/api/auth/me/settings"))
        .json(&json!({"theme": "light"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
}

#[tokio::test]
async fn http_settings_get_defaults_patch_partial_and_validate() {
    let (server, _users) = TestServer::new();
    let c = client();
    let cookie = login(&c, &server.addr, "admin", "password123").await;

    let r = c
        .get(&server.url("/api/auth/me/settings"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let body: serde_json::Value = r.json().await.unwrap();
    assert_eq!(body["settings"]["theme"], "dark");
    assert_eq!(body["settings"]["language"], "en");
    assert_eq!(body["settings"]["files_view"], "grid");
    assert_eq!(body["settings"]["notes_default_share"], "");
    assert_eq!(body["settings"]["notes_default_folder"], "");

    let r = c
        .patch(&server.url("/api/auth/me/settings"))
        .header("Cookie", &cookie)
        .json(&json!({"theme": "light", "files_view": "list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let body: serde_json::Value = r.json().await.unwrap();
    assert_eq!(body["settings"]["theme"], "light");
    assert_eq!(body["settings"]["language"], "en");
    assert_eq!(body["settings"]["files_view"], "list");

    // Invalid values -> 400 JSON, persisted settings unchanged.
    let r = c
        .patch(&server.url("/api/auth/me/settings"))
        .header("Cookie", &cookie)
        .json(&json!({"theme": "neon"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    let body: serde_json::Value = r.json().await.unwrap();
    assert!(body["error"].as_str().unwrap().contains("theme"));

    let r = c
        .patch(&server.url("/api/auth/me/settings"))
        .header("Cookie", &cookie)
        .json(&json!({"notes_default_folder": "bad/folder"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);

    // Malformed JSON -> 400 JSON.
    let r = c
        .patch(&server.url("/api/auth/me/settings"))
        .header("Cookie", &cookie)
        .header("Content-Type", "application/json")
        .body("{not json")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    let body: serde_json::Value = r.json().await.unwrap();
    assert!(body["error"].as_str().is_some());

    // Reload persists the accepted patch.
    let r = c
        .get(&server.url("/api/auth/me/settings"))
        .header("Cookie", &cookie)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = r.json().await.unwrap();
    assert_eq!(body["settings"]["theme"], "light");
    assert_eq!(body["settings"]["files_view"], "list");
    let path = server._tmp.path().join("users/admin.toml");
    assert!(path.exists());
    let raw = std::fs::read_to_string(path).unwrap();
    let parsed: toml::Value = toml::from_str(&raw).unwrap();
    assert_eq!(parsed["theme"].as_str(), Some("light"));
}

#[tokio::test]
async fn http_settings_per_user_isolation_and_api_key_identity() {
    let (server, users) = TestServer::new();
    let c = client();
    let admin_cookie = login(&c, &server.addr, "admin", "password123").await;
    let bob_cookie = login(&c, &server.addr, "bob", "bobpass123").await;

    let patch = |cookie: String, body: serde_json::Value| {
        let c = c.clone();
        let url = server.url("/api/auth/me/settings");
        async move {
            let r = c
                .patch(&url)
                .header("Cookie", cookie)
                .json(&body)
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), 200);
            r.json::<serde_json::Value>().await.unwrap()
        }
    };

    let admin = patch(admin_cookie.clone(), json!({"theme": "light"})).await;
    assert_eq!(admin["settings"]["theme"], "light");

    let bob = patch(bob_cookie.clone(), json!({"files_view": "list"})).await;
    assert_eq!(bob["settings"]["theme"], "dark");
    assert_eq!(bob["settings"]["files_view"], "list");

    // Admin unchanged by Bob's patch.
    let r = c
        .get(&server.url("/api/auth/me/settings"))
        .header("Cookie", &admin_cookie)
        .send()
        .await
        .unwrap();
    let body: serde_json::Value = r.json().await.unwrap();
    assert_eq!(body["settings"]["theme"], "light");
    assert_eq!(body["settings"]["files_view"], "grid");

    // API key acting as bob sees bob's settings, not admin's.
    let key = users.create_api_key("ci", "bob", None).unwrap();
    let r = c
        .get(&server.url("/api/auth/me/settings"))
        .header("Authorization", format!("Bearer {key}"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let body: serde_json::Value = r.json().await.unwrap();
    assert_eq!(body["settings"]["theme"], "dark");
    assert_eq!(body["settings"]["files_view"], "list");

    let r = c
        .patch(&server.url("/api/auth/me/settings"))
        .header("Authorization", format!("Bearer {key}"))
        .json(&json!({"language": "de"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let body: serde_json::Value = r.json().await.unwrap();
    assert_eq!(body["settings"]["language"], "de");

    // Admin's settings file was not touched.
    let admin_raw = std::fs::read_to_string(server._tmp.path().join("users/admin.toml")).unwrap();
    assert!(admin_raw.contains("theme = \"light\""));
    assert!(!admin_raw.contains("language = \"de\""));
    assert!(server._tmp.path().join("users/bob.toml").exists());
}
