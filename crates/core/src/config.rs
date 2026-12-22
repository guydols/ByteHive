use crate::error::CoreError;
use crate::users::{ApiKey, Group, UserEntry};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct FrameworkConfig {
    #[serde(default)]
    pub framework: FrameworkSection,

    #[serde(default)]
    pub users: Vec<UserEntry>,

    #[serde(default)]
    pub groups: Vec<Group>,

    #[serde(default)]
    pub api_keys: Vec<ApiKey>,

    #[serde(default)]
    pub apps: HashMap<String, toml::Value>,

    /// `[logging]` — server log file and bus JSONL retention. Optional;
    /// every field has a default.
    #[serde(default)]
    pub logging: LoggingConfig,

    /// `[spaces] base_dirs = [...]` — roots under which shares may be
    /// created. Named `spaces` (NOT `[shares]`) because `[[shares]]` is
    /// already an array-of-tables in this schema; a `[shares]` table and
    /// `[[shares]]` array cannot coexist in TOML. `shares_settings` is
    /// accepted as a deserialization alias.
    #[serde(default, alias = "shares_settings")]
    pub spaces: SpacesConfig,

    /// `[[shares]]` — configured sync roots.
    #[serde(default)]
    pub shares: Vec<ShareDef>,

    /// `[[grants]]` — ACL grants for shares.
    #[serde(default)]
    pub grants: Vec<GrantDef>,
}

/// `[spaces]` section: allowed base directories for share creation.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct SpacesConfig {
    pub base_dirs: Vec<String>,
}

/// One `[[shares]]` entry.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct ShareDef {
    pub id: String,
    pub name: String,
    pub path: String,
    pub owner: String,
}

/// One `[[grants]]` entry.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct GrantDef {
    pub share_id: String,
    pub principal_type: String,
    pub principal: String,
    pub role: String,
    #[serde(default)]
    pub prefix: String,
}

impl GrantDef {
    /// Normalised prefix: trim surrounding whitespace and leading/trailing
    /// `/`, while preserving a single separator between components.
    pub fn normalized_prefix(&self) -> String {
        self.prefix
            .split('/')
            .map(str::trim)
            .filter(|p| !p.is_empty() && *p != ".")
            .collect::<Vec<_>>()
            .join("/")
    }
}

/// `[logging]` section. See config.toml for documentation of each knob.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct LoggingConfig {
    /// Logs root directory. `None` = `<binary dir>/logs`.
    pub dir: Option<String>,
    /// Rotate a log file once it would exceed this many MiB. `0` = no rotation.
    pub max_file_mb: u64,
    /// Rotated copies kept per stream (`name.log.1` … `name.log.N`).
    pub max_files: u32,
    /// Delete rotated files older than this many days. `0` = keep forever.
    pub retention_days: u64,
    /// Cap on total bytes in the logs dir (MiB); oldest rotated files go first.
    /// `0` = no cap.
    pub max_total_mb: u64,
    /// Seconds between cleanup passes. `0` = cleanup at startup only.
    pub cleanup_interval_secs: u64,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            dir: None,
            max_file_mb: 10,
            max_files: 5,
            retention_days: 14,
            max_total_mb: 500,
            cleanup_interval_secs: 3600,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FrameworkSection {
    #[serde(default = "default_http_addr")]
    pub http_addr: String,

    #[serde(default)]
    pub http_token: String,

    #[serde(default)]
    pub web_root: String,

    #[serde(default = "default_log_level")]
    pub log_level: String,
}

impl Default for FrameworkSection {
    fn default() -> Self {
        Self {
            http_addr: default_http_addr(),
            http_token: String::new(),
            web_root: String::new(),
            log_level: default_log_level(),
        }
    }
}

impl FrameworkSection {
    /// Return a copy with surrounding whitespace trimmed from the fields
    /// where trimming is meaningful (`http_addr`, `web_root`, `log_level`).
    /// The token is left verbatim so secrets are never silently altered.
    pub fn normalized(&self) -> Self {
        Self {
            http_addr: self.http_addr.trim().to_string(),
            http_token: self.http_token.clone(),
            web_root: self.web_root.trim().to_string(),
            log_level: self.log_level.trim().to_string(),
        }
    }

    /// Validate the framework settings edited through the admin UI.
    ///
    /// * `http_addr`: trimmed non-empty `host:port` (hostname or bracketed
    ///   IPv6; port 1..=65535; no whitespace or control characters).
    /// * `log_level`: one of `trace|debug|info|warn|error`.
    /// * `web_root`: may be empty; no control characters or newlines.
    /// * `http_token`: may be empty; no control characters or newlines.
    pub fn validate(&self) -> Result<(), CoreError> {
        let addr = self.http_addr.trim();
        if addr.is_empty() {
            return Err(CoreError::Config("http_addr must not be empty".into()));
        }
        if addr.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(CoreError::Config(
                "http_addr must not contain whitespace or control characters".into(),
            ));
        }
        let (host, port_str) = if let Some(rest) = addr.strip_prefix('[') {
            let Some(close) = rest.find(']') else {
                return Err(CoreError::Config(
                    "http_addr has an unterminated IPv6 bracket".into(),
                ));
            };
            let host = &rest[..close];
            if host.is_empty() || host.parse::<std::net::Ipv6Addr>().is_err() {
                return Err(CoreError::Config(
                    "http_addr has an invalid bracketed IPv6 host".into(),
                ));
            }
            let after = &rest[close + 1..];
            let Some(port) = after.strip_prefix(':') else {
                return Err(CoreError::Config(
                    "http_addr must be host:port (missing port)".into(),
                ));
            };
            (host, port)
        } else {
            let Some((host, port)) = addr.rsplit_once(':') else {
                return Err(CoreError::Config(
                    "http_addr must be host:port".into(),
                ));
            };
            if host.is_empty() {
                return Err(CoreError::Config(
                    "http_addr host must not be empty".into(),
                ));
            }
            if host.contains(':') || host.contains('[') || host.contains(']') {
                return Err(CoreError::Config(
                    "http_addr has an invalid host".into(),
                ));
            }
            let host_ok = host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
            if !host_ok {
                return Err(CoreError::Config(
                    "http_addr has an invalid host".into(),
                ));
            }
            (host, port)
        };
        let _ = host;
        if port_str.is_empty() || !port_str.chars().all(|c| c.is_ascii_digit()) {
            return Err(CoreError::Config(
                "http_addr port must be a number between 1 and 65535".into(),
            ));
        }
        let port: u32 = port_str
            .parse()
            .map_err(|_| CoreError::Config("http_addr port is out of range".into()))?;
        if !(1..=65535).contains(&port) {
            return Err(CoreError::Config(
                "http_addr port must be between 1 and 65535".into(),
            ));
        }

        let log_level = self.log_level.trim();
        match log_level {
            "trace" | "debug" | "info" | "warn" | "error" => {}
            _ => {
                return Err(CoreError::Config(
                    "log_level must be one of trace, debug, info, warn, error".into(),
                ))
            }
        }

        if self.web_root.chars().any(|c| c.is_control() || c == '\n' || c == '\r') {
            return Err(CoreError::Config(
                "web_root must not contain control characters or newlines".into(),
            ));
        }
        if self.http_token.chars().any(|c| c.is_control() || c == '\n' || c == '\r') {
            return Err(CoreError::Config(
                "http_token must not contain control characters or newlines".into(),
            ));
        }
        Ok(())
    }
}

fn default_http_addr() -> String {
    "0.0.0.0:9000".into()
}
fn default_log_level() -> String {
    "info".into()
}

impl FrameworkConfig {
    /// Parse + validate TOML text. Trims `api_keys[*].as_user` and rejects any
    /// key whose `as_user` is empty after trimming (decision 8 / §3.11).
    pub fn from_toml(raw: &str) -> Result<Self, CoreError> {
        let mut cfg: FrameworkConfig =
            toml::from_str(raw).map_err(|e| CoreError::Config(format!("TOML parse error: {e}")))?;
        cfg.normalize_and_validate()?;
        Ok(cfg)
    }

    /// Normalise in-memory values and run [`Self::validate`].
    pub fn normalize_and_validate(&mut self) -> Result<(), CoreError> {
        for key in &mut self.api_keys {
            key.as_user = key.as_user.trim().to_string();
        }
        self.validate()
    }

    /// Structural validation of config invariants.
    pub fn validate(&self) -> Result<(), CoreError> {
        for key in &self.api_keys {
            if key.as_user.trim().is_empty() {
                return Err(CoreError::Config(format!(
                    "api_keys entry '{}' has an empty as_user (must be a non-empty user label)",
                    key.name
                )));
            }
        }
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Self, CoreError> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| CoreError::Config(format!("cannot read {path:?}: {e}")))?;
        Self::from_toml(&raw)
    }

    pub fn load_raw(path: &Path) -> String {
        std::fs::read_to_string(path).unwrap_or_default()
    }

    pub fn app_config(&self, name: &str) -> AppConfig {
        AppConfig {
            inner: self
                .apps
                .get(name)
                .cloned()
                .unwrap_or(toml::Value::Table(toml::map::Map::new())),
        }
    }
}

#[derive(Debug, Clone)]
pub struct AppConfig {
    pub(crate) inner: toml::Value,
}

impl AppConfig {
    pub fn empty() -> Self {
        AppConfig {
            inner: toml::Value::Table(toml::map::Map::new()),
        }
    }

    pub fn get<T: serde::de::DeserializeOwned>(&self) -> Result<T, CoreError> {
        self.inner
            .clone()
            .try_into()
            .map_err(|e: toml::de::Error| CoreError::Config(e.to_string()))
    }

    pub fn raw(&self) -> &toml::Value {
        &self.inner
    }
}

#[cfg(test)]
#[path = "../tests/unit/unit_test_config_logging.rs"]
mod logging_config_tests;

#[cfg(test)]
#[path = "../tests/unit/unit_test_config_properties.rs"]
mod config_property_tests;
