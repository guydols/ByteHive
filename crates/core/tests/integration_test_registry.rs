use bytehive_core::app::{App, AppContext, AppManifest};
use bytehive_core::bus::MessageBus;
use bytehive_core::config::{FrameworkConfig, FrameworkSection};
use bytehive_core::error::CoreError;
use bytehive_core::http::{HttpRequest, HttpResponse};
use bytehive_core::registry::{AppRegistry, AppStatus};
use bytehive_core::shares::ShareStore;
use bytehive_core::users::UserStore;
use std::collections::HashMap;
use std::sync::Arc;

struct MockApp {
    name: &'static str,
    start_called: std::sync::atomic::AtomicBool,
    stop_called: std::sync::atomic::AtomicBool,
    start_count: std::sync::atomic::AtomicUsize,
    stop_count: std::sync::atomic::AtomicUsize,
    fail_start: std::sync::atomic::AtomicBool,
}

impl MockApp {
    fn new(name: &'static str) -> Self {
        Self {
            name,
            start_called: std::sync::atomic::AtomicBool::new(false),
            stop_called: std::sync::atomic::AtomicBool::new(false),
            start_count: std::sync::atomic::AtomicUsize::new(0),
            stop_count: std::sync::atomic::AtomicUsize::new(0),
            fail_start: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

impl App for MockApp {
    fn manifest(&self) -> AppManifest {
        AppManifest {
            name: self.name,
            version: "1.0",
            description: "mock",
            http_prefix: Some("/api/mock"),
            ui_prefix: Some("/apps/mock"),
            nav_label: "Mock",
            nav_icon: "M",
            show_in_nav: true,
            subscriptions: &[],
            publishes: &[],
        }
    }

    fn start(&self, _ctx: AppContext) -> Result<(), CoreError> {
        self.start_called
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.start_count
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if self.fail_start.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(CoreError::App("mock start failure detail".into()));
        }
        Ok(())
    }

    fn stop(&self) {
        self.stop_called
            .store(true, std::sync::atomic::Ordering::SeqCst);
        self.stop_count
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

fn define_mock_catalog(reg: &Arc<AppRegistry>, app: Arc<MockApp>) {
    let factory: bytehive_core::AppFactory = Arc::new(
        move |_fw: &bytehive_core::config::FrameworkConfig| -> Arc<dyn App> {
            let app: Arc<dyn App> = app.clone();
            app
        },
    );
    reg.define_app(factory);
}

fn test_setup_with_apps(
    apps: HashMap<String, toml::Value>,
) -> (Arc<AppRegistry>, Arc<MockApp>, tempfile::TempDir) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let config_path = tmp.path().join("config.toml");
    let bus = MessageBus::new();
    let config = Arc::new(bytehive_core::config::FrameworkConfig {
        framework: FrameworkSection::default(),
        users: vec![],
        groups: vec![],
        api_keys: vec![],
        apps,
        logging: Default::default(),
        spaces: Default::default(),
        shares: vec![],
        grants: vec![],
    });
    let user_store = UserStore::empty();
    let shares = ShareStore::from_config(&config, None);
    let reg = AppRegistry::new(bus, config, user_store, config_path, shares);
    let app = Arc::new(MockApp::new("mock"));
    (reg, app, tmp)
}

fn test_setup() -> (Arc<AppRegistry>, Arc<MockApp>, tempfile::TempDir) {
    test_setup_with_apps(HashMap::new())
}

#[test]
fn register_app_starts_it() {
    let (reg, app, _tmp) = test_setup();
    reg.register(app.clone()).unwrap();
    assert!(app.start_called.load(std::sync::atomic::Ordering::SeqCst));
    assert!(!app.stop_called.load(std::sync::atomic::Ordering::SeqCst));
}

#[test]
fn register_duplicate_fails() {
    let (reg, app, _tmp) = test_setup();
    reg.register(app.clone()).unwrap();
    let err = reg.register(app).unwrap_err();
    assert!(matches!(err, CoreError::AppAlreadyRegistered(_)));
}

#[test]
fn stop_app_stops_running_app() {
    let (reg, app, _tmp) = test_setup();
    reg.register(app.clone()).unwrap();
    reg.stop_app("mock").unwrap();
    assert!(app.stop_called.load(std::sync::atomic::Ordering::SeqCst));
    let info = reg.app_info("mock").unwrap();
    assert_eq!(info.status, AppStatus::Stopped);
}

#[test]
fn start_stopped_app_restarts() {
    let (reg, app, _tmp) = test_setup();
    reg.register(app.clone()).unwrap();
    reg.stop_app("mock").unwrap();
    app.start_called
        .store(false, std::sync::atomic::Ordering::SeqCst);
    reg.start_app("mock").unwrap();
    assert!(app.start_called.load(std::sync::atomic::Ordering::SeqCst));
}

#[test]
fn update_config_modifies_stored_config() {
    let (reg, app, _tmp) = test_setup();
    reg.register(app.clone()).unwrap();
    let toml_str = "key = \"new_value\"";
    reg.update_config("mock", toml_str).unwrap();
    let info = reg.app_info("mock").unwrap();
    assert!(info.config_toml.contains("new_value"));
}

#[test]
fn route_http_returns_404_for_unhandled_path() {
    let (reg, app, _tmp) = test_setup();
    reg.register(app.clone()).unwrap();
    let req = HttpRequest {
        method: "GET".to_string(),
        path: "/api/mock/status".to_string(),
        query: "".to_string(),
        headers: HashMap::new(),
        body: vec![],
        auth: None,
    };
    let resp = reg.route_http(&req);
    assert_eq!(resp.status, 404);
}

struct RespondingApp;

impl App for RespondingApp {
    fn manifest(&self) -> AppManifest {
        AppManifest {
            name: "responder",
            version: "1.0",
            description: "responds to HTTP",
            http_prefix: Some("/api/responder"),
            ui_prefix: None,
            nav_label: "", // empty → should fall back to name
            nav_icon: "R",
            show_in_nav: false,
            subscriptions: &[],
            publishes: &[],
        }
    }

    fn start(&self, _ctx: AppContext) -> Result<(), CoreError> {
        Ok(())
    }

    fn stop(&self) {}

    fn handle_http(&self, _req: &HttpRequest) -> Option<HttpResponse> {
        Some(HttpResponse::ok_text("pong"))
    }
}

fn responder_setup() -> (Arc<AppRegistry>, tempfile::TempDir) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let config_path = tmp.path().join("config.toml");
    let bus = MessageBus::new();
    let config = Arc::new(bytehive_core::config::FrameworkConfig {
        framework: FrameworkSection::default(),
        users: vec![],
        groups: vec![],
        api_keys: vec![],
        apps: HashMap::new(),
        logging: Default::default(),
        spaces: Default::default(),
        shares: vec![],
        grants: vec![],
    });
    let user_store = UserStore::empty();
    let shares = ShareStore::from_config(&config, None);
    let reg = AppRegistry::new(bus, config, user_store, config_path, shares);
    (reg, tmp)
}

#[test]
fn route_http_returns_app_response() {
    let (reg, _tmp) = responder_setup();
    reg.register(Arc::new(RespondingApp)).unwrap();
    let req = HttpRequest {
        method: "GET".to_string(),
        path: "/api/responder/ping".to_string(),
        query: "".to_string(),
        headers: HashMap::new(),
        body: vec![],
        auth: None,
    };
    let resp = reg.route_http(&req);
    assert_eq!(resp.status, 200);
}

#[test]
fn stop_all_clears_all_apps() {
    let (reg, app, _tmp) = test_setup();
    reg.register(app.clone()).unwrap();
    reg.stop_all();
    assert!(reg.all_app_infos().is_empty());
}

#[test]
fn restart_app_stops_then_restarts() {
    let (reg, app, _tmp) = test_setup();
    reg.register(app.clone()).unwrap();
    reg.restart_app("mock").unwrap();
    let info = reg.app_info("mock").unwrap();
    assert_eq!(info.status, AppStatus::Running);
}

#[test]
fn app_info_unknown_returns_none() {
    let (reg, _, _tmp) = test_setup();
    assert!(reg.app_info("nonexistent").is_none());
}

#[test]
fn get_known_app_returns_some() {
    let (reg, app, _tmp) = test_setup();
    reg.register(app.clone()).unwrap();
    assert!(reg.get("mock").is_some());
}

#[test]
fn get_unknown_app_returns_none() {
    let (reg, _, _tmp) = test_setup();
    assert!(reg.get("unknown").is_none());
}

#[test]
fn manifests_returns_all_registered() {
    let (reg, app, _tmp) = test_setup();
    reg.register(app.clone()).unwrap();
    let manifests = reg.manifests();
    assert_eq!(manifests.len(), 1);
    assert_eq!(manifests[0].name, "mock");
}

#[test]
fn all_app_infos_returns_all() {
    let (reg, app, _tmp) = test_setup();
    reg.register(app.clone()).unwrap();
    let infos = reg.all_app_infos();
    assert_eq!(infos.len(), 1);
    assert_eq!(infos[0].name, "mock");
}

#[test]
fn nav_label_empty_falls_back_to_name() {
    let (reg, _tmp) = responder_setup();
    reg.register(Arc::new(RespondingApp)).unwrap();
    let info = reg.app_info("responder").unwrap();
    // nav_label is "" in manifest → to_info() must substitute the app name
    assert_eq!(info.nav_label, "responder");
}

#[test]
fn stop_app_unknown_returns_error() {
    let (reg, _, _tmp) = test_setup();
    let err = reg.stop_app("does_not_exist").unwrap_err();
    assert!(matches!(err, CoreError::AppNotFound(_)));
}

#[test]
fn start_app_unknown_returns_error() {
    let (reg, _, _tmp) = test_setup();
    let err = reg.start_app("does_not_exist").unwrap_err();
    assert!(matches!(err, CoreError::AppNotFound(_)));
}

#[test]
fn stop_already_stopped_is_ok() {
    let (reg, app, _tmp) = test_setup();
    reg.register(app.clone()).unwrap();
    reg.stop_app("mock").unwrap();
    // Stopping an already-stopped app must be a silent no-op
    assert!(reg.stop_app("mock").is_ok());
}

#[test]
fn start_already_running_is_ok() {
    let (reg, app, _tmp) = test_setup();
    reg.register(app.clone()).unwrap();
    // start_app while already Running must succeed without restarting
    assert!(reg.start_app("mock").is_ok());
}

#[test]
fn update_config_unknown_returns_error() {
    let (reg, _, _tmp) = test_setup();
    let err = reg.update_config("ghost", "key = \"v\"").unwrap_err();
    assert!(matches!(err, CoreError::AppNotFound(_)));
}

#[test]
fn update_config_invalid_toml_returns_error() {
    let (reg, app, _tmp) = test_setup();
    reg.register(app.clone()).unwrap();
    let err = reg.update_config("mock", "not [[[ valid toml").unwrap_err();
    assert!(matches!(err, CoreError::Config(_)));
}

#[test]
fn app_info_config_json_contains_configured_values_and_reflects_updates() {
    let mut apps = HashMap::new();
    apps.insert(
        "mock".to_string(),
        toml::from_str::<toml::Value>("theme = \"dark\"\ncount = 3").unwrap(),
    );
    let (reg, app, _tmp) = test_setup_with_apps(apps);
    reg.register(app).unwrap();

    let info = reg.app_info("mock").unwrap();
    assert_eq!(info.config_json["theme"], "dark");
    assert_eq!(info.config_json["count"], 3);

    reg.update_config(
        "mock",
        "theme = \"light\"\n\n[features]\nbeta = true\n",
    )
    .unwrap();

    let info = reg.app_info("mock").unwrap();
    assert_eq!(info.config_json["theme"], "light");
    assert_eq!(info.config_json["features"]["beta"], true);
    assert!(info.config_json.get("count").is_none());
    assert!(info.config_toml.contains("light"));
}

#[test]
fn update_config_persists_to_config_file_and_replaces_nested_app_sections() {
    let (reg, app, tmp) = test_setup();
    reg.register(app).unwrap();
    let config_path = tmp.path().join("config.toml");
    let original = r#"# top-level comment
[framework]
http_addr = "127.0.0.1:9000"

# users comment
[[users]]
username = "admin"
password_hash = "hash"

# old mock section
[apps.mock]
theme = "dark"

[[apps.mock.shares]]
id = "old-share"
name = "Old"

# keep other app
[apps.other]
root = "/tmp/other"

# trailing comment
"#;
    std::fs::write(&config_path, original).unwrap();

    reg.update_config(
        "mock",
        "theme = \"light\"\n\n[[shares]]\nid = \"new-share\"\nname = \"New\"\npath = \"/srv/new\"\nowner = \"admin\"\n",
    )
    .unwrap();

    let raw = std::fs::read_to_string(&config_path).unwrap();
    assert!(raw.contains("# top-level comment"), "{raw}");
    assert!(raw.contains("# users comment"), "{raw}");
    assert!(raw.contains("[framework]"), "{raw}");
    assert!(raw.contains("http_addr = \"127.0.0.1:9000\""), "{raw}");
    assert!(raw.contains("[[users]]"), "{raw}");
    assert!(raw.contains("username = \"admin\""), "{raw}");
    assert!(raw.contains("# keep other app"), "{raw}");
    assert!(raw.contains("[apps.other]"), "{raw}");
    assert!(raw.contains("root = \"/tmp/other\""), "{raw}");
    assert!(raw.contains("# trailing comment"), "{raw}");

    // Old app section and nested shares removed; fresh content inserted.
    assert!(!raw.contains("old-share"), "{raw}");
    assert!(!raw.contains("theme = \"dark\""), "{raw}");
    assert!(raw.contains("[apps.mock]"), "{raw}");
    assert!(raw.contains("theme = \"light\""), "{raw}");
    assert!(raw.contains("[[apps.mock.shares]]"), "{raw}");
    assert!(raw.contains("id = \"new-share\""), "{raw}");

    // Fresh section stays at the first replaced section position.
    let users_pos = raw.find("[[users]]").unwrap();
    let mock_pos = raw.find("[apps.mock]").unwrap();
    let other_pos = raw.find("[apps.other]").unwrap();
    assert!(users_pos < mock_pos && mock_pos < other_pos, "{raw}");

    let cfg = bytehive_core::config::FrameworkConfig::from_toml(&raw).unwrap();
    let mock_cfg = cfg.apps.get("mock").expect("mock app persisted");
    assert_eq!(mock_cfg["theme"].as_str(), Some("light"));
    assert_eq!(mock_cfg["shares"][0]["id"].as_str(), Some("new-share"));
    assert_eq!(cfg.apps["other"]["root"].as_str(), Some("/tmp/other"));
}

#[test]
fn update_config_errors_do_not_modify_config_file_or_live_config() {
    let mut apps = HashMap::new();
    apps.insert(
        "mock".to_string(),
        toml::from_str::<toml::Value>("theme = \"dark\"").unwrap(),
    );
    let (reg, app, tmp) = test_setup_with_apps(apps);
    reg.register(app).unwrap();
    let config_path = tmp.path().join("config.toml");
    let original = "# untouched\n[framework]\nhttp_addr = \"127.0.0.1:9000\"\n\n[apps.mock]\ntheme = \"dark\"\n";
    std::fs::write(&config_path, original).unwrap();

    let err = reg.update_config("ghost", "theme = \"light\"").unwrap_err();
    assert!(matches!(err, CoreError::AppNotFound(_)));
    assert_eq!(std::fs::read_to_string(&config_path).unwrap(), original);

    let err = reg.update_config("mock", "not [[[ valid toml").unwrap_err();
    assert!(matches!(err, CoreError::Config(_)));
    assert_eq!(std::fs::read_to_string(&config_path).unwrap(), original);

    let info = reg.app_info("mock").unwrap();
    assert_eq!(info.config_json["theme"], "dark");
}

#[test]
fn catalog_app_available_as_not_configured_without_slot() {
    let (reg, app, _tmp) = test_setup();
    define_mock_catalog(&reg, app.clone());

    // Defining the catalog entry must not register/start the app.
    assert!(!app.start_called.load(std::sync::atomic::Ordering::SeqCst));
    assert!(reg.all_app_infos().is_empty());
    assert!(reg.app_info("mock").is_none());

    let infos = reg.available_app_infos();
    assert_eq!(infos.len(), 1);
    assert_eq!(infos[0].name, "mock");
    assert_eq!(infos[0].nav_label, "Mock");
    assert_eq!(infos[0].status, AppStatus::NotConfigured);
    assert_eq!(infos[0].status_detail.as_deref(), Some("Not configured"));
    assert!(infos[0].uptime_secs.is_none());
    assert_eq!(infos[0].config_json, serde_json::json!({}));
    assert_eq!(
        serde_json::to_value(&infos[0].status).unwrap(),
        serde_json::json!("not_configured")
    );

    let info = reg.available_app_info("mock").expect("catalog info");
    assert_eq!(info.status, AppStatus::NotConfigured);
    assert_eq!(info.status_detail.as_deref(), Some("Not configured"));
    assert!(reg.available_app_info("ghost").is_none());
}

#[test]
fn catalog_app_config_update_without_slot_persists_and_reflects_stopped() {
    let (reg, app, tmp) = test_setup();
    define_mock_catalog(&reg, app.clone());

    reg.update_config("mock", "theme = \"light\"").unwrap();

    let raw = std::fs::read_to_string(tmp.path().join("config.toml")).unwrap();
    assert!(raw.contains("[apps.mock]"), "{raw}");
    assert!(raw.contains("theme = \"light\""), "{raw}");
    assert!(reg.all_app_infos().is_empty());

    let info = reg.available_app_info("mock").expect("catalog info");
    assert_eq!(info.status, AppStatus::Stopped);
    assert_eq!(info.status_detail.as_deref(), Some("Not started"));
    assert_eq!(info.config_json["theme"], "light");
    assert!(info.config_toml.contains("light"));
    assert!(info.uptime_secs.is_none());

    // Registering after saving config picks up the persisted section.
    reg.register(app.clone()).unwrap();
    let slot_info = reg.app_info("mock").expect("slot registered");
    assert_eq!(slot_info.status, AppStatus::Running);
    assert_eq!(slot_info.config_json["theme"], "light");
    let available = reg.available_app_infos();
    assert_eq!(available.len(), 1);
    assert_eq!(available[0].status, AppStatus::Running);
}

#[test]
fn catalog_app_start_requires_config_then_lifecycle_works() {
    use std::sync::atomic::Ordering::SeqCst;

    let (reg, app, _tmp) = test_setup();
    define_mock_catalog(&reg, app.clone());

    let err = reg.start_app("mock").unwrap_err();
    match &err {
        CoreError::Config(msg) => {
            assert!(msg.contains("not configured"), "{msg}");
            assert!(msg.contains("apps.mock"), "{msg}");
        }
        other => panic!("expected config error, got {other:?}"),
    }
    assert!(!app.start_called.load(SeqCst));
    assert!(reg.all_app_infos().is_empty());
    assert_eq!(
        reg.available_app_info("mock").unwrap().status,
        AppStatus::NotConfigured
    );

    // Catalog-aware stop/restart on an unstarted app.
    reg.stop_app("mock").unwrap();
    let err = reg.restart_app("mock").unwrap_err();
    assert!(matches!(err, CoreError::Config(_)));

    reg.update_config("mock", "theme = \"dark\"").unwrap();
    assert_eq!(
        reg.available_app_info("mock").unwrap().status,
        AppStatus::Stopped
    );

    reg.start_app("mock").unwrap();
    assert!(app.start_called.load(SeqCst));
    assert_eq!(app.start_count.load(SeqCst), 1);
    let info = reg.app_info("mock").expect("slot registered");
    assert_eq!(info.status, AppStatus::Running);
    assert_eq!(info.config_json["theme"], "dark");
    let available = reg.available_app_infos();
    assert_eq!(available.len(), 1);
    assert_eq!(available[0].status, AppStatus::Running);

    reg.stop_app("mock").unwrap();
    assert_eq!(app.stop_count.load(SeqCst), 1);
    assert_eq!(reg.app_info("mock").unwrap().status, AppStatus::Stopped);
    assert_eq!(reg.available_app_infos()[0].status, AppStatus::Stopped);

    reg.restart_app("mock").unwrap();
    assert_eq!(app.start_count.load(SeqCst), 2);
    assert_eq!(reg.app_info("mock").unwrap().status, AppStatus::Running);

    // Unknown apps keep the existing AppNotFound behavior.
    assert!(matches!(
        reg.stop_app("ghost").unwrap_err(),
        CoreError::AppNotFound(_)
    ));
    assert!(matches!(
        reg.start_app("ghost").unwrap_err(),
        CoreError::AppNotFound(_)
    ));
    assert!(matches!(
        reg.restart_app("ghost").unwrap_err(),
        CoreError::AppNotFound(_)
    ));
}

#[test]
fn register_failure_retains_failed_slot_with_detail_and_can_retry() {
    use std::sync::atomic::Ordering::SeqCst;

    let (reg, app, _tmp) = test_setup();
    app.fail_start.store(true, SeqCst);

    let err = reg.register(app.clone()).unwrap_err();
    assert!(matches!(err, CoreError::App(_)));
    assert!(!app.stop_called.load(SeqCst));

    let info = reg.app_info("mock").expect("failed slot retained");
    assert_eq!(info.status, AppStatus::Failed);
    let detail = info.status_detail.clone().expect("status detail");
    assert!(detail.contains("mock start failure detail"), "{detail}");
    assert!(info.uptime_secs.is_none());
    assert_eq!(reg.all_app_infos().len(), 1);
    let available = reg.available_app_infos();
    assert_eq!(available.len(), 1);
    assert_eq!(available[0].status, AppStatus::Failed);
    assert!(available[0]
        .status_detail
        .as_deref()
        .unwrap_or("")
        .contains("mock start failure detail"));

    // Update config and retry start on the failed slot.
    reg.update_config("mock", "theme = \"light\"").unwrap();
    app.fail_start.store(false, SeqCst);
    reg.start_app("mock").unwrap();
    let info = reg.app_info("mock").unwrap();
    assert_eq!(info.status, AppStatus::Running);
    assert_eq!(info.config_json["theme"], "light");
    assert!(info.status_detail.is_none());
}

#[test]
fn catalog_failed_start_retained_as_failed_and_slot_retry_includes_detail() {
    use std::sync::atomic::Ordering::SeqCst;

    let (reg, app, _tmp) = test_setup();
    define_mock_catalog(&reg, app.clone());
    reg.update_config("mock", "theme = \"dark\"").unwrap();

    app.fail_start.store(true, SeqCst);
    let err = reg.start_app("mock").unwrap_err();
    assert!(err.to_string().contains("mock start failure detail"));

    let info = reg.app_info("mock").expect("failed slot retained");
    assert_eq!(info.status, AppStatus::Failed);
    assert!(info
        .status_detail
        .as_deref()
        .unwrap_or("")
        .contains("mock start failure detail"));
    assert!(info.uptime_secs.is_none());
    assert_eq!(reg.all_app_infos().len(), 1);
    let available = reg.available_app_infos();
    assert_eq!(available.len(), 1);
    assert_eq!(available[0].status, AppStatus::Failed);

    // Update config, retry start from Failed slot: failure error includes detail.
    reg.update_config("mock", "theme = \"light\"").unwrap();
    reg.stop_app("mock").unwrap();
    let err = reg.start_app("mock").unwrap_err();
    let msg = err.to_string();
    assert!(msg.contains("failed to start"), "{msg}");
    assert!(msg.contains("mock start failure detail"), "{msg}");
    assert_eq!(reg.app_info("mock").unwrap().status, AppStatus::Failed);

    // Successful retry uses updated config.
    app.fail_start.store(false, SeqCst);
    reg.start_app("mock").unwrap();
    let info = reg.app_info("mock").unwrap();
    assert_eq!(info.status, AppStatus::Running);
    assert_eq!(info.config_json["theme"], "light");
    assert!(info.status_detail.is_none());
}

#[test]
fn clear_app_config_unknown_app_errors_without_touching_config() {
    let (reg, _app, tmp) = test_setup();
    let config_path = tmp.path().join("config.toml");
    let original = "# keep\n[framework]\nhttp_addr = \"127.0.0.1:9000\"\n";
    std::fs::write(&config_path, original).unwrap();

    let err = reg.clear_app_config("ghost").unwrap_err();
    assert!(matches!(err, CoreError::AppNotFound(_)));
    assert_eq!(std::fs::read_to_string(&config_path).unwrap(), original);
}

#[test]
fn clear_app_config_stops_and_removes_slot_preserving_other_sections() {
    let (reg, app, tmp) = test_setup();
    reg.register(app.clone()).unwrap();
    let config_path = tmp.path().join("config.toml");
    let original = "# top comment\n[framework]\nhttp_addr = \"127.0.0.1:9000\"\n\n[apps.mock]\ntheme = \"old\"\n\n# keep other\n[apps.other]\nroot = \"/tmp/other\"\n";
    std::fs::write(&config_path, original).unwrap();
    reg.update_config("mock", "theme = \"dark\"").unwrap();

    reg.clear_app_config("mock").unwrap();

    assert!(app.stop_called.load(std::sync::atomic::Ordering::SeqCst));
    assert!(reg.app_info("mock").is_none());
    assert!(reg.available_app_info("mock").is_none());
    assert!(reg.all_app_infos().is_empty());
    assert!(reg.available_app_infos().is_empty());

    let raw = std::fs::read_to_string(&config_path).unwrap();
    assert!(raw.contains("# top comment"), "{raw}");
    assert!(raw.contains("# keep other"), "{raw}");
    assert!(raw.contains("[apps.other]"), "{raw}");
    assert!(raw.contains("root = \"/tmp/other\""), "{raw}");
    assert!(!raw.contains("[apps.mock]"), "{raw}");
    assert!(!raw.contains("theme = \"dark\""), "{raw}");
    let cfg = FrameworkConfig::load(&config_path).unwrap();
    assert!(!cfg.apps.contains_key("mock"));
    assert_eq!(cfg.apps["other"]["root"].as_str(), Some("/tmp/other"));
}

#[test]
fn clear_app_config_removes_catalog_config_and_returns_to_not_configured() {
    let (reg, app, tmp) = test_setup();
    define_mock_catalog(&reg, app.clone());
    reg.update_config("mock", "theme = \"dark\"").unwrap();
    let config_path = tmp.path().join("config.toml");
    assert!(std::fs::read_to_string(&config_path)
        .unwrap()
        .contains("[apps.mock]"));

    reg.clear_app_config("mock").unwrap();

    assert!(reg.all_app_infos().is_empty());
    let info = reg
        .available_app_info("mock")
        .expect("catalog entry remains");
    assert_eq!(info.status, AppStatus::NotConfigured);
    assert_eq!(info.status_detail.as_deref(), Some("Not configured"));
    assert_eq!(info.config_json, serde_json::json!({}));
    let raw = std::fs::read_to_string(&config_path).unwrap();
    assert!(!raw.contains("[apps.mock]"), "{raw}");
    assert!(!raw.contains("theme = \"dark\""), "{raw}");
    let cfg = FrameworkConfig::load(&config_path).unwrap();
    assert!(!cfg.apps.contains_key("mock"));

    // Catalog app can be configured and started again after clearing.
    reg.update_config("mock", "theme = \"light\"").unwrap();
    reg.start_app("mock").unwrap();
    assert_eq!(reg.app_info("mock").unwrap().status, AppStatus::Running);
    assert_eq!(reg.app_info("mock").unwrap().config_json["theme"], "light");
}

struct SlowApp {
    entered: std::sync::mpsc::Sender<()>,
    release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}

impl App for SlowApp {
    fn manifest(&self) -> AppManifest {
        AppManifest {
            name: "slow",
            version: "1.0",
            description: "slow handler",
            http_prefix: Some("/api/slow"),
            ui_prefix: None,
            nav_label: "Slow",
            nav_icon: "S",
            show_in_nav: false,
            subscriptions: &[],
            publishes: &[],
        }
    }

    fn start(&self, _ctx: AppContext) -> Result<(), CoreError> {
        Ok(())
    }

    fn stop(&self) {}

    fn handle_http(&self, _req: &HttpRequest) -> Option<HttpResponse> {
        let _ = self.entered.send(());
        self.release
            .lock()
            .unwrap()
            .recv()
            .expect("release signal");
        Some(HttpResponse::ok_text("done"))
    }
}

#[test]
fn route_http_releases_slots_lock_before_calling_handler() {
    use std::sync::mpsc;
    use std::time::Duration;

    let (reg, _tmp) = responder_setup();
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    reg.register(Arc::new(SlowApp {
        entered: entered_tx,
        release: std::sync::Mutex::new(release_rx),
    }))
    .unwrap();

    let req = HttpRequest {
        method: "GET".to_string(),
        path: "/api/slow/wait".to_string(),
        query: "".to_string(),
        headers: HashMap::new(),
        body: vec![],
        auth: None,
    };
    let route_reg = Arc::clone(&reg);
    let route_thread = std::thread::spawn(move || route_reg.route_http(&req));

    entered_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("handler did not start");

    // A writer (stopping the app) must not be blocked by the in-flight
    // handler: the registry read lock is released before handle_http.
    let (done_tx, done_rx) = mpsc::channel();
    let stop_reg = Arc::clone(&reg);
    let stop_thread = std::thread::spawn(move || {
        let res = stop_reg.stop_app("slow");
        let _ = done_tx.send(res);
    });
    let stop_result = done_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("registry writer blocked while handler was running");
    assert!(stop_result.is_ok(), "stop_app failed: {stop_result:?}");

    release_tx.send(()).expect("release handler");
    let resp = route_thread.join().expect("route thread panicked");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"done");
    stop_thread.join().expect("stop thread panicked");

    // A stopped app is skipped on subsequent dispatches.
    let resp = reg.route_http(&HttpRequest {
        method: "GET".to_string(),
        path: "/api/slow/wait".to_string(),
        query: "".to_string(),
        headers: HashMap::new(),
        body: vec![],
        auth: None,
    });
    assert_eq!(resp.status, 404);
}
