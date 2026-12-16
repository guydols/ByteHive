//! Per-user web/UI settings (v4.4 §3.10).
//!
//! Settings live in `<config_dir>/users/<username>.toml`. Writes are atomic
//! (same-directory temp file + `fsync` + `rename` + directory `fsync`) and
//! serialised with a process-wide lock so concurrent PATCH requests cannot
//! lose each other's updates.

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub const THEME_DARK: &str = "dark";
pub const THEME_LIGHT: &str = "light";
pub const FILES_VIEW_GRID: &str = "grid";
pub const FILES_VIEW_LIST: &str = "list";

pub const MAX_LANGUAGE_CHARS: usize = 16;
pub const MAX_SHARE_NAME_CHARS: usize = 64;
pub const MAX_FOLDER_CHARS: usize = 255;

/// Serialises read-modify-write cycles for settings files.
static SETTINGS_LOCK: Mutex<()> = Mutex::new(());
static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UserSettings {
    pub theme: String,
    pub language: String,
    pub files_view: String,
    pub notes_default_share: String,
    pub notes_default_folder: String,
}

impl Default for UserSettings {
    fn default() -> Self {
        Self {
            theme: THEME_DARK.to_string(),
            language: "en".to_string(),
            files_view: FILES_VIEW_GRID.to_string(),
            notes_default_share: String::new(),
            notes_default_folder: String::new(),
        }
    }
}

/// Partial settings update (PATCH). Missing fields keep their current value.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UserSettingsPatch {
    pub theme: Option<String>,
    pub language: Option<String>,
    pub files_view: Option<String>,
    pub notes_default_share: Option<String>,
    pub notes_default_folder: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettingsError {
    Invalid(String),
    InvalidUser(String),
    Io(String),
}

impl std::fmt::Display for SettingsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SettingsError::Invalid(m) => write!(f, "{m}"),
            SettingsError::InvalidUser(m) => write!(f, "{m}"),
            SettingsError::Io(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for SettingsError {}

impl UserSettings {
    /// Apply a partial update and validate the result.
    pub fn apply_patch(&self, patch: &UserSettingsPatch) -> Result<Self, SettingsError> {
        let mut next = self.clone();
        if let Some(v) = &patch.theme {
            next.theme = v.clone();
        }
        if let Some(v) = &patch.language {
            next.language = v.clone();
        }
        if let Some(v) = &patch.files_view {
            next.files_view = v.clone();
        }
        if let Some(v) = &patch.notes_default_share {
            next.notes_default_share = v.clone();
        }
        if let Some(v) = &patch.notes_default_folder {
            next.notes_default_folder = v.clone();
        }
        next.validate_and_normalize()?;
        Ok(next)
    }

    /// Validate schema values and normalise surrounding whitespace.
    pub fn validate_and_normalize(&mut self) -> Result<(), SettingsError> {
        self.theme = self.theme.trim().to_string();
        if self.theme != THEME_DARK && self.theme != THEME_LIGHT {
            return Err(SettingsError::Invalid(format!(
                "invalid theme {:?} (expected \"dark\" or \"light\")",
                self.theme
            )));
        }

        self.language = self.language.trim().to_string();
        if self.language.is_empty()
            || self.language.chars().count() > MAX_LANGUAGE_CHARS
            || !self
                .language
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(SettingsError::Invalid(format!(
                "invalid language {:?} (1-{MAX_LANGUAGE_CHARS} chars: letters, digits, '-' or '_')",
                self.language
            )));
        }

        self.files_view = self.files_view.trim().to_string();
        if self.files_view != FILES_VIEW_GRID && self.files_view != FILES_VIEW_LIST {
            return Err(SettingsError::Invalid(format!(
                "invalid files_view {:?} (expected \"grid\" or \"list\")",
                self.files_view
            )));
        }

        self.notes_default_share = self.notes_default_share.trim().to_string();
        validate_single_component(
            "notes_default_share",
            &self.notes_default_share,
            MAX_SHARE_NAME_CHARS,
            true,
        )?;

        self.notes_default_folder = self.notes_default_folder.trim().to_string();
        validate_single_component(
            "notes_default_folder",
            &self.notes_default_folder,
            MAX_FOLDER_CHARS,
            true,
        )?;

        Ok(())
    }

    pub fn validate(&self) -> Result<(), SettingsError> {
        let mut copy = self.clone();
        copy.validate_and_normalize()
    }
}

fn validate_single_component(
    field: &str,
    value: &str,
    max_chars: usize,
    allow_empty: bool,
) -> Result<(), SettingsError> {
    if value.is_empty() {
        if allow_empty {
            return Ok(());
        }
        return Err(SettingsError::Invalid(format!("{field} must not be empty")));
    }
    if value.chars().count() > max_chars {
        return Err(SettingsError::Invalid(format!(
            "{field} must be at most {max_chars} characters"
        )));
    }
    if value.chars().any(|c| c.is_control() || c == '\0') {
        return Err(SettingsError::Invalid(format!(
            "{field} must not contain control characters"
        )));
    }
    if value.contains('/') || value.contains('\\') {
        return Err(SettingsError::Invalid(format!(
            "{field} must not contain path separators"
        )));
    }
    if value == "." || value == ".." || value.contains("..") || value == ".bh_filesync" {
        return Err(SettingsError::Invalid(format!(
            "{field} must be a single plain name"
        )));
    }
    if value.starts_with('.') {
        return Err(SettingsError::Invalid(format!(
            "{field} must not start with '.'"
        )));
    }
    Ok(())
}

/// Validate a username for use as a settings file name. The name is a single
/// path component; separators, traversal and control characters are rejected.
pub fn validate_settings_username(username: &str) -> Result<&str, SettingsError> {
    let name = username.trim();
    if name.is_empty() {
        return Err(SettingsError::InvalidUser(
            "username must not be empty".into(),
        ));
    }
    if name.chars().count() > 128 {
        return Err(SettingsError::InvalidUser(
            "username is too long for a settings file".into(),
        ));
    }
    if name == "." || name == ".." || name.contains("..") {
        return Err(SettingsError::InvalidUser(
            "invalid username for settings file".into(),
        ));
    }
    if name
        .chars()
        .any(|c| c == '/' || c == '\\' || c == '\0' || c.is_control())
    {
        return Err(SettingsError::InvalidUser(
            "username must not contain path separators or control characters".into(),
        ));
    }
    Ok(name)
}

/// Store handle for per-user settings files under `<config_dir>/users`.
#[derive(Debug, Clone)]
pub struct SettingsStore {
    config_dir: PathBuf,
}

impl SettingsStore {
    pub fn new(config_dir: impl Into<PathBuf>) -> Self {
        Self {
            config_dir: config_dir.into(),
        }
    }

    /// Derive the config directory from the framework config path. Existing
    /// directories are accepted directly (some tests pass the directory as
    /// `config_path`); otherwise the file's parent directory is used.
    pub fn from_config_path(config_path: &Path) -> Self {
        let dir = if config_path.is_dir() {
            config_path.to_path_buf()
        } else {
            config_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf()
        };
        Self::new(dir)
    }

    pub fn config_dir(&self) -> &Path {
        &self.config_dir
    }

    pub fn users_dir(&self) -> PathBuf {
        self.config_dir.join("users")
    }

    pub fn user_path(&self, username: &str) -> Result<PathBuf, SettingsError> {
        let name = validate_settings_username(username)?;
        Ok(self.users_dir().join(format!("{name}.toml")))
    }

    /// Load one user's settings. A missing file yields defaults.
    pub fn get(&self, username: &str) -> Result<UserSettings, SettingsError> {
        let path = self.user_path(username)?;
        match fs::read_to_string(&path) {
            Ok(raw) => {
                let mut s: UserSettings = toml::from_str(&raw).map_err(|e| {
                    SettingsError::Io(format!("cannot parse settings file {}: {e}", path.display()))
                })?;
                s.validate_and_normalize()?;
                Ok(s)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(UserSettings::default()),
            Err(e) => Err(SettingsError::Io(format!(
                "cannot read settings file {}: {e}",
                path.display()
            ))),
        }
    }

    /// Apply a partial update, validate, and atomically persist the result.
    pub fn patch(
        &self,
        username: &str,
        patch: &UserSettingsPatch,
    ) -> Result<UserSettings, SettingsError> {
        let path = self.user_path(username)?;
        let _guard = SETTINGS_LOCK.lock();

        let current = match fs::read_to_string(&path) {
            Ok(raw) => {
                let mut s: UserSettings = toml::from_str(&raw).map_err(|e| {
                    SettingsError::Io(format!("cannot parse settings file {}: {e}", path.display()))
                })?;
                s.validate_and_normalize()?;
                s
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => UserSettings::default(),
            Err(e) => {
                return Err(SettingsError::Io(format!(
                    "cannot read settings file {}: {e}",
                    path.display()
                )))
            }
        };

        let next = current.apply_patch(patch)?;
        let raw = toml::to_string_pretty(&next)
            .map_err(|e| SettingsError::Io(format!("cannot serialize settings: {e}")))?;
        atomic_write(&path, &raw)
            .map_err(|e| SettingsError::Io(format!("cannot write {}: {e}", path.display())))?;
        Ok(next)
    }
}

fn tmp_sibling_path(target: &Path) -> PathBuf {
    let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let name = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("settings");
    let tmp_name = format!(".{name}.{}.{}.tmp", std::process::id(), n);
    target.with_file_name(tmp_name)
}

fn sync_dir(dir: &Path) {
    if let Ok(f) = File::open(dir) {
        let _ = f.sync_all();
    }
}

fn atomic_write(target: &Path, content: &str) -> std::io::Result<()> {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let tmp = tmp_sibling_path(target);
    let result = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, target)?;
        sync_dir(parent);
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}
