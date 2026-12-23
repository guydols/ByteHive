use serde::{Deserialize, Serialize};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub const APP_NAME: &str = "bytehive-filesync";

const VALID_LOG_LEVELS: &[&str] = &["error", "warn", "info", "debug", "trace"];

const CONFIG_FILE_NAME: &str = "config.toml";
const BACKUP_FILE_NAME: &str = "config.toml.bak";

/// Top-level keys owned by the structured GUI config. Unknown top-level keys
/// found in an existing config file are preserved across structured saves.
const KNOWN_CONFIG_KEYS: &[&str] = &[
    "shares",
    "exclude_patterns",
    "exclude_regex",
    "log_level",
    "server_url",
];

/// Result of loading the GUI config with explicit failure detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigLoad {
    /// No config file exists yet.
    Missing,
    /// A valid config (or a legacy config that was successfully migrated).
    Valid(GuiConfig),
    /// The file exists but could not be parsed or failed validation; the
    /// original file was left untouched.
    Invalid {
        path: PathBuf,
        message: String,
        raw: String,
    },
}

/// One configured client share in the GUI (`[[shares]]`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuiShareConfig {
    pub name: String,
    pub server_addr: String,
    pub local: PathBuf,
    #[serde(default)]
    pub share_id: String,
    #[serde(default)]
    pub adopt: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct GuiConfig {
    /// Optional server HTTP base URL (`http://` or `https://`) used for
    /// login and share discovery. Empty when unset (older configs).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub server_url: String,

    #[serde(default)]
    pub shares: Vec<GuiShareConfig>,

    #[serde(default)]
    pub exclude_patterns: Vec<String>,

    #[serde(default)]
    pub exclude_regex: Vec<String>,

    /// Minimum log level for the GUI client process.
    /// Accepted values: "error", "warn", "info", "debug", "trace".
    /// Falls back to "info" when absent.  Can be overridden at runtime
    /// by setting the RUST_LOG environment variable.
    #[serde(default)]
    pub log_level: Option<String>,
}

impl GuiConfig {
    pub fn config_dir() -> PathBuf {
        dirs::config_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(APP_NAME)
    }

    pub fn config_path_in(dir: &Path) -> PathBuf {
        dir.join(CONFIG_FILE_NAME)
    }

    pub fn config_path() -> PathBuf {
        Self::config_path_in(&Self::config_dir())
    }

    /// Load the config from `dir` and report why loading failed, if it did.
    /// A legacy pre-4b5ac21 config is backed up and migrated in place.
    pub fn load_status_from_dir(dir: &Path) -> ConfigLoad {
        let path = Self::config_path_in(dir);
        let raw = match fs::read_to_string(&path) {
            Ok(raw) => raw,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return ConfigLoad::Missing,
            Err(e) => {
                return ConfigLoad::Invalid {
                    path,
                    message: format!("Could not read config file: {e}"),
                    raw: String::new(),
                };
            }
        };

        let parsed_value: toml::Value = match toml::from_str(&raw) {
            Ok(value) => value,
            Err(e) => {
                return ConfigLoad::Invalid {
                    path,
                    message: format!("Invalid TOML: {e}"),
                    raw,
                };
            }
        };

        if let Some(table) = parsed_value.as_table() {
            if is_legacy_config_table(table) {
                return match migrate_legacy_config(&path, dir, &raw, &parsed_value) {
                    Ok(cfg) => ConfigLoad::Valid(cfg),
                    Err(message) => ConfigLoad::Invalid {
                        path,
                        message,
                        raw,
                    },
                };
            }
        }

        match Self::from_toml_str(&raw) {
            Ok(cfg) => match cfg.validate_for_settings() {
                Ok(()) => ConfigLoad::Valid(cfg),
                Err(message) => ConfigLoad::Invalid {
                    path,
                    message,
                    raw,
                },
            },
            Err(e) => ConfigLoad::Invalid {
                path,
                message: format!("Invalid config: {e}"),
                raw,
            },
        }
    }

    /// Load the config from the default GUI config directory with explicit
    /// status.
    pub fn load_status() -> ConfigLoad {
        Self::load_status_from_dir(&Self::config_dir())
    }

    pub fn load_from_dir(dir: &Path) -> Option<Self> {
        match Self::load_status_from_dir(dir) {
            ConfigLoad::Valid(cfg) => Some(cfg),
            _ => None,
        }
    }

    pub fn load() -> Option<Self> {
        Self::load_from_dir(&Self::config_dir())
    }

    /// Atomically save this configuration, creating a backup of any differing
    /// existing file and preserving unknown top-level keys.
    pub fn save_to_dir(&self, dir: &Path) -> io::Result<()> {
        fs::create_dir_all(dir)?;
        let path = Self::config_path_in(dir);
        let existing_bytes = match fs::read(&path) {
            Ok(bytes) => Some(bytes),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        let existing_str = existing_bytes
            .as_ref()
            .and_then(|bytes| std::str::from_utf8(bytes).ok());
        let existing_is_table = existing_str
            .map(|raw| matches!(toml::from_str::<toml::Value>(raw), Ok(toml::Value::Table(_))))
            .unwrap_or(false);
        let content = render_config_with_existing(
            if existing_is_table { existing_str } else { None },
            self,
        )
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;

        if let Some(bytes) = existing_bytes.as_ref() {
            if bytes.as_slice() == content.as_bytes() {
                return Ok(());
            }
            // Structured saves keep the first backup unless the previous file
            // was unparseable, in which case its content must not be lost.
            let mode = if existing_is_table {
                BackupMode::KeepFirst
            } else {
                BackupMode::UniqueIfPresent
            };
            write_backup_bytes(dir, bytes, mode)?;
        }

        write_atomic(&path, &content)?;
        log::info!("gui: saved config to {}", path.display());
        Ok(())
    }

    pub fn save(&self) -> io::Result<()> {
        self.save_to_dir(&Self::config_dir())
    }

    /// Pretty-serialize this configuration as TOML.
    pub fn to_toml_string(&self) -> Result<String, toml::ser::Error> {
        toml::to_string_pretty(self)
    }

    /// Parse a `GuiConfig` from TOML text.
    pub fn from_toml_str(raw: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(raw)
    }

    /// Read the exact raw config file contents from `dir`, if present.
    pub fn load_raw_from_dir(dir: &Path) -> Option<String> {
        fs::read_to_string(Self::config_path_in(dir)).ok()
    }

    /// Read the exact raw config file contents from the default config dir.
    pub fn load_raw() -> Option<String> {
        Self::load_raw_from_dir(&Self::config_dir())
    }

    /// Write exactly `raw` to the config file in `dir`, creating `dir` if
    /// needed. The previous file (if different) is backed up first and the
    /// write is atomic.
    pub fn save_raw_to_dir(dir: &Path, raw: &str) -> io::Result<()> {
        fs::create_dir_all(dir)?;
        let path = Self::config_path_in(dir);
        let existing_bytes = match fs::read(&path) {
            Ok(bytes) => Some(bytes),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        if let Some(bytes) = existing_bytes.as_ref() {
            if bytes.as_slice() == raw.as_bytes() {
                return Ok(());
            }
            write_backup_bytes(dir, bytes, BackupMode::KeepFirst)?;
        }
        write_atomic(&path, raw)?;
        log::info!("gui: saved raw config to {}", path.display());
        Ok(())
    }

    /// Write exactly `raw` to the default config file.
    pub fn save_raw(raw: &str) -> io::Result<()> {
        Self::save_raw_to_dir(&Self::config_dir(), raw)
    }

    /// Create an explicit backup of the existing config file in `dir`.
    /// Uses `config.toml.bak` when no backup exists yet, otherwise a unique
    /// `config.toml.bak-<timestamp>` path. Returns the backup path.
    pub fn backup_config_file(dir: &Path) -> io::Result<PathBuf> {
        let path = Self::config_path_in(dir);
        let bytes = fs::read(&path)?;
        let backup = write_backup_bytes(dir, &bytes, BackupMode::UniqueIfPresent)?
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::AlreadyExists, "backup path unavailable")
            })?;
        Ok(backup)
    }

    /// Validate this configuration for the desktop settings UI.
    pub fn validate_for_settings(&self) -> Result<(), String> {
        if self.shares.is_empty() {
            return Err("At least one share must be configured.".to_string());
        }

        let mut seen_names = std::collections::HashSet::new();
        for (idx, share) in self.shares.iter().enumerate() {
            let position = idx + 1;
            let name = share.name.trim();
            if name.is_empty() {
                return Err(format!("Share {position} is missing a name."));
            }
            if share.server_addr.trim().is_empty() {
                return Err(format!(
                    "Share {position} (\"{name}\") is missing a server address."
                ));
            }
            if share.local.as_os_str().is_empty()
                || share.local.to_string_lossy().trim().is_empty()
            {
                return Err(format!(
                    "Share {position} (\"{name}\") is missing a local folder."
                ));
            }
            if !seen_names.insert(name) {
                return Err(format!("Duplicate share name \"{name}\"."));
            }
        }

        if !self.server_url.is_empty() {
            validate_server_url(&self.server_url)?;
        }

        if let Some(level) = &self.log_level {
            if !VALID_LOG_LEVELS.contains(&level.as_str()) {
                return Err(format!(
                    "Invalid log level \"{level}\". Expected one of: {}.",
                    VALID_LOG_LEVELS.join(", ")
                ));
            }
        }

        Ok(())
    }

    pub fn is_complete(&self) -> bool {
        self.validate_for_settings().is_ok()
    }

    pub fn primary_local(&self) -> Option<&PathBuf> {
        self.shares.first().map(|s| &s.local)
    }
}

impl GuiShareConfig {
    pub fn to_app_config(&self) -> crate::app::ClientShareConfig {
        crate::app::ClientShareConfig {
            name: self.name.clone(),
            server_addr: self.server_addr.clone(),
            local: self.local.clone(),
            share_id: self.share_id.clone(),
            adopt: self.adopt,
        }
    }
}

impl From<&crate::app::ClientShareConfig> for GuiShareConfig {
    fn from(c: &crate::app::ClientShareConfig) -> Self {
        Self {
            name: c.name.clone(),
            server_addr: c.server_addr.clone(),
            local: c.local.clone(),
            share_id: c.share_id.clone(),
            adopt: c.adopt,
        }
    }
}

/// Validate a server HTTP base URL and return its normalized form (trimmed,
/// trailing `/` removed). Accepts `http://` or `https://` URLs with a host.
pub fn validate_server_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Server URL is empty.".to_string());
    }
    if trimmed
        .chars()
        .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err("Server URL must not contain whitespace or control characters.".to_string());
    }
    let (scheme, after_scheme) = if let Some(rest) = trimmed.strip_prefix("http://") {
        ("http://", rest)
    } else if let Some(rest) = trimmed.strip_prefix("https://") {
        ("https://", rest)
    } else {
        return Err("Server URL must start with http:// or https://.".to_string());
    };
    let rest = after_scheme.trim_end_matches('/');
    if rest.is_empty() {
        return Err("Server URL is missing a host.".to_string());
    }
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return Err("Server URL is missing a host.".to_string());
    }
    let host = if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some(end) = after_bracket.find(']') else {
            return Err("Server URL has an invalid IPv6 host.".to_string());
        };
        if end == 0 {
            return Err("Server URL is missing a host.".to_string());
        }
        &after_bracket[..end]
    } else {
        authority.split(':').next().unwrap_or("")
    };
    if host.is_empty() {
        return Err("Server URL is missing a host.".to_string());
    }
    Ok(format!("{scheme}{rest}"))
}

/// Derive the default FileSync sync address (`host:7878`) from a server HTTP
/// URL. Returns an empty string when no host can be extracted.
pub fn derive_sync_addr(server_url: &str) -> String {
    let trimmed = server_url.trim();
    let rest = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .unwrap_or(trimmed);
    let authority = rest.split('/').next().unwrap_or("").trim();
    if authority.is_empty() {
        return String::new();
    }
    let host = if let Some(after_bracket) = authority.strip_prefix('[') {
        match after_bracket.find(']') {
            Some(end) if end > 0 => format!("[{}]", &after_bracket[..end]),
            _ => return String::new(),
        }
    } else {
        authority.split(':').next().unwrap_or("").to_string()
    };
    if host.is_empty() || host.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return String::new();
    }
    format!("{host}:7878")
}

/// Validate a per-share FileSync sync address (`host:port`) and return the
/// trimmed form.
pub fn validate_sync_addr(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Enter the sync address (host:port).".to_string());
    }
    if trimmed
        .chars()
        .any(|c| c.is_whitespace() || c.is_control())
    {
        return Err("Sync address must not contain whitespace or control characters.".to_string());
    }
    if trimmed.contains("://") {
        return Err("Sync address must be host:port (no http:// prefix).".to_string());
    }
    let (host, port) = if let Some(after_bracket) = trimmed.strip_prefix('[') {
        let Some(end) = after_bracket.find(']') else {
            return Err("Sync address has an invalid IPv6 host.".to_string());
        };
        let host = &after_bracket[..end];
        let Some(port) = after_bracket[end + 1..].strip_prefix(':') else {
            return Err("Sync address must be host:port.".to_string());
        };
        (host, port)
    } else {
        let Some((host, port)) = trimmed.rsplit_once(':') else {
            return Err("Sync address must be host:port.".to_string());
        };
        (host, port)
    };
    if host.is_empty() {
        return Err("Sync address is missing a host.".to_string());
    }
    let port: u16 = port
        .parse()
        .map_err(|_| "Sync address port must be a number (1-65535).".to_string())?;
    if port == 0 {
        return Err("Sync address port must be a number (1-65535).".to_string());
    }
    Ok(trimmed.to_string())
}

/// Serialize `cfg` while keeping unknown top-level keys from `existing` when
/// it is a valid TOML table. Known keys are always overlaid from `cfg`.
pub fn render_config_with_existing(
    existing: Option<&str>,
    cfg: &GuiConfig,
) -> Result<String, toml::ser::Error> {
    if let Some(raw) = existing {
        if let Ok(toml::Value::Table(mut table)) = toml::from_str::<toml::Value>(raw) {
            let cfg_value = toml::Value::try_from(cfg)?;
            if let toml::Value::Table(cfg_table) = cfg_value {
                for key in KNOWN_CONFIG_KEYS {
                    match cfg_table.get(*key) {
                        Some(value) => {
                            table.insert((*key).to_string(), value.clone());
                        }
                        None => {
                            table.remove(*key);
                        }
                    }
                }
                // Keys from the retired pre-shares schema must never linger
                // (auth_token in particular is intentionally discarded).
                for legacy_key in ["server_addr", "sync_root", "auth_token"] {
                    table.remove(legacy_key);
                }
                return toml::to_string_pretty(&toml::Value::Table(table));
            }
        }
    }
    cfg.to_toml_string()
}

fn is_legacy_config_table(table: &toml::map::Map<String, toml::Value>) -> bool {
    !table.contains_key("shares")
        && table.contains_key("server_addr")
        && table.contains_key("sync_root")
}

fn parse_legacy_string_array(
    table: &toml::map::Map<String, toml::Value>,
    key: &str,
) -> Result<Vec<String>, String> {
    let Some(value) = table.get(key) else {
        return Ok(Vec::new());
    };
    let Some(array) = value.as_array() else {
        return Err(format!("Legacy config \"{key}\" must be an array of strings."));
    };
    let mut out = Vec::with_capacity(array.len());
    for item in array {
        let Some(s) = item.as_str() else {
            return Err(format!("Legacy config \"{key}\" must be an array of strings."));
        };
        out.push(s.to_string());
    }
    Ok(out)
}

fn parse_legacy_config(value: &toml::Value) -> Result<GuiConfig, String> {
    let Some(table) = value.as_table() else {
        return Err("Config root must be a TOML table.".to_string());
    };
    let server_addr = table
        .get("server_addr")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Legacy config is missing a valid server_addr.".to_string())?
        .to_string();
    let sync_root = table
        .get("sync_root")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Legacy config is missing a valid sync_root.".to_string())?
        .to_string();
    let exclude_patterns = parse_legacy_string_array(table, "exclude_patterns")?;
    let exclude_regex = parse_legacy_string_array(table, "exclude_regex")?;
    let log_level = match table.get("log_level") {
        None => None,
        Some(toml::Value::String(level)) => Some(level.clone()),
        Some(_) => return Err("Legacy config log_level must be a string.".to_string()),
    };
    let cfg = GuiConfig {
        server_url: String::new(),
        shares: vec![GuiShareConfig {
            name: "default".to_string(),
            server_addr,
            local: PathBuf::from(sync_root),
            share_id: String::new(),
            adopt: false,
        }],
        exclude_patterns,
        exclude_regex,
        log_level,
    };
    cfg.validate_for_settings()
        .map_err(|e| format!("Legacy config is invalid: {e}"))?;
    Ok(cfg)
}

fn migrate_legacy_config(
    path: &Path,
    dir: &Path,
    raw: &str,
    value: &toml::Value,
) -> Result<GuiConfig, String> {
    let cfg = parse_legacy_config(value)?;
    let content = cfg
        .to_toml_string()
        .map_err(|e| format!("Could not serialize migrated config: {e}"))?;
    write_backup_bytes(dir, raw.as_bytes(), BackupMode::UniqueIfPresent)
        .map_err(|e| format!("Could not back up legacy config: {e}"))?;
    write_atomic(path, &content).map_err(|e| format!("Could not migrate legacy config: {e}"))?;
    log::info!(
        "gui: migrated legacy config at {} to the current shares schema",
        path.display()
    );
    Ok(cfg)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BackupMode {
    /// Write `config.toml.bak` only if it does not exist yet.
    KeepFirst,
    /// Write `config.toml.bak` when absent, otherwise a unique suffixed path.
    UniqueIfPresent,
}

fn unique_backup_path(dir: &Path) -> PathBuf {
    let mut candidate = dir.join(format!("{BACKUP_FILE_NAME}-{}", crate::timestamp_id()));
    let mut counter = 1u32;
    while candidate.exists() {
        candidate = dir.join(format!(
            "{BACKUP_FILE_NAME}-{}-{counter}",
            crate::timestamp_id()
        ));
        counter += 1;
    }
    candidate
}

fn write_backup_bytes(
    dir: &Path,
    bytes: &[u8],
    mode: BackupMode,
) -> io::Result<Option<PathBuf>> {
    fs::create_dir_all(dir)?;
    let default_path = dir.join(BACKUP_FILE_NAME);
    let dest = if !default_path.exists() {
        default_path
    } else {
        match mode {
            BackupMode::KeepFirst => return Ok(None),
            BackupMode::UniqueIfPresent => unique_backup_path(dir),
        }
    };
    fs::write(&dest, bytes)?;
    log::info!("gui: backed up config to {}", dest.display());
    Ok(Some(dest))
}

fn write_atomic(path: &Path, content: &str) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(CONFIG_FILE_NAME);
    let tmp = parent.join(format!(".{file_name}.tmp-{:x}", crate::timestamp_id()));
    {
        use std::io::Write;
        let mut file = fs::File::create(&tmp)?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
    }
    match fs::rename(&tmp, path) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/unit_test_gui_config.rs"]
mod tests;
