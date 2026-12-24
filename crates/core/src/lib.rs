pub mod app;
pub mod audit;
pub mod auth;
pub mod bus;
pub mod config;
pub mod config_store;
pub mod crypto;
pub mod error;
pub mod html;
pub mod http;
pub mod log_query;
pub mod logging;
pub mod registry;
pub mod safefs;
pub mod settings;
pub mod shares;
pub mod trash;
pub mod user_events;
pub mod users;

pub use app::{App, AppContext, AppManifest};
pub use auth::Auth;
pub use bus::{BusMessage, MessageBus};
pub use config::{
    AppConfig, FrameworkConfig, GrantDef, ShareDef, SpacesConfig,
};
pub use config_store::ConfigStore;
pub use error::CoreError;
pub use http::{ApiServer, HttpRequest, HttpResponse};
pub use registry::{AppFactory, AppInfo, AppRegistry, AppStatus};
pub use settings::{SettingsError, SettingsStore, UserSettings, UserSettingsPatch};
pub use shares::{
    normalize_prefix, role_at, CascadeReport, Role, ShareError, ShareId, ShareStore,
};
pub use trash::{TrashEntry, TrashManager, TrashRestoreError, clear_ledger_covering};
pub use users::{
    ApiKey, ApiKeyInfo, AuthContext, AuthMethod, Group, Session, UserEntry, UserInfo, UserStore,
    GROUP_ADMIN, GROUP_USER,
};

pub fn timestamp_now() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}
