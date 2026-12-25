use super::*;
use crate::config::FrameworkConfig;

fn state_with(users: Arc<UserStore>) -> (ApiState, tempfile::TempDir) {
    let tmp = tempfile::tempdir().expect("Failed to create tempdir");
    let bus = MessageBus::new();
    let cfg = Arc::new(FrameworkConfig::default());
    let shares = ShareStore::from_config(&cfg, None);
    let registry = AppRegistry::new(
        bus.clone(),
        cfg,
        Arc::clone(&users),
        tmp.path().join("config.toml"),
        Arc::clone(&shares),
    );
    let state = ApiState {
        registry,
        bus,
        users,
        shares,
        settings: SettingsStore::new(tmp.path()),
        login_limiter: Arc::new(crate::ratelimit::AttemptLimiter::new(
            crate::ratelimit::LOGIN_MAX_ATTEMPTS,
            crate::ratelimit::LOGIN_WINDOW_MS,
        )),
        login_ip_limiter: Arc::new(crate::ratelimit::AttemptLimiter::new(
            crate::ratelimit::LOGIN_IP_MAX_ATTEMPTS,
            crate::ratelimit::LOGIN_IP_WINDOW_MS,
        )),
    };
    (state, tmp)
}

#[tokio::test]
async fn export_includes_shares_grants_and_spaces() {
    let raw = r#"
[framework]
http_addr = "127.0.0.1:9000"

[spaces]
base_dirs = ["/srv/data", "/mnt/cloud"]

[[shares]]
id = "s1"
name = "Docs"
path = "/srv/data/docs"
owner = "admin"

[[grants]]
share_id = "s1"
principal_type = "user"
principal = "alice"
role = "editor"
prefix = "team/"
"#;
    let users = UserStore::new(vec![], vec![], vec![], None, raw.to_string());
    let (state, _tmp) = state_with(users);
    let resp = export_config_handler(State(state)).await.into_response();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let body = String::from_utf8_lossy(&bytes);

    assert!(body.contains("[spaces]"), "body: {body}");
    assert!(body.contains("\"/srv/data\""), "body: {body}");
    assert!(body.contains("[[shares]]"), "body: {body}");
    assert!(body.contains("id = \"s1\""), "body: {body}");
    assert!(body.contains("[[grants]]"), "body: {body}");
    assert!(body.contains("principal = \"alice\""), "body: {body}");
    assert!(body.contains("prefix = \"team/\""), "body: {body}");

    // Exported non-auth sections remain valid TOML.
    let parsed: toml::Value = toml::from_str(&body).expect("export is valid TOML");
    assert_eq!(parsed["spaces"]["base_dirs"][0].as_str(), Some("/srv/data"));
    assert_eq!(parsed["shares"][0]["name"].as_str(), Some("Docs"));
    assert_eq!(parsed["grants"][0]["role"].as_str(), Some("editor"));
}

#[tokio::test]
async fn export_without_shares_is_still_valid() {
    let users = UserStore::empty();
    let (state, _tmp) = state_with(users);
    let resp = export_config_handler(State(state)).await.into_response();
    assert_eq!(resp.status(), StatusCode::OK);
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .unwrap();
    let body = String::from_utf8_lossy(&bytes);
    assert!(!body.contains("[[shares]]"));
    assert!(!body.contains("[spaces]"));
    let _: toml::Value = toml::from_str(&body).expect("export is valid TOML");
}
